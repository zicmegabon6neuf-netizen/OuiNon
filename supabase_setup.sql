-- FOOD MARKET — configuration Supabase adaptée aux tables existantes
-- À exécuter dans Supabase > SQL Editor.

-- 1) RLS : activer la sécurité au niveau des lignes
ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

-- Droits API nécessaires (les politiques RLS ci-dessous filtrent ensuite les lignes).
GRANT SELECT ON public.products TO anon, authenticated;
GRANT INSERT, UPDATE, DELETE ON public.products TO authenticated;
GRANT SELECT, UPDATE ON public.orders TO authenticated;
GRANT SELECT ON public.profiles TO authenticated;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO authenticated;

-- 2) Fonction de vérification du rôle administrateur (évite la récursion RLS)
CREATE OR REPLACE FUNCTION public.is_food_market_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles
    WHERE id = auth.uid() AND role = 'admin'
  );
$$;

REVOKE ALL ON FUNCTION public.is_food_market_admin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_food_market_admin() TO anon, authenticated;

-- 3) Politiques catalogue : tout le monde voit les produits actifs,
-- seuls les administrateurs peuvent gérer le catalogue.
DROP POLICY IF EXISTS "Public can read active products" ON public.products;
CREATE POLICY "Public can read active products"
ON public.products FOR SELECT TO anon, authenticated
USING (active = true OR public.is_food_market_admin());

DROP POLICY IF EXISTS "Admins manage products" ON public.products;
CREATE POLICY "Admins manage products"
ON public.products FOR ALL TO authenticated
USING (public.is_food_market_admin())
WITH CHECK (public.is_food_market_admin());

-- 4) Profils : chaque utilisateur peut lire son propre profil.
DROP POLICY IF EXISTS "Users read own profile" ON public.profiles;
CREATE POLICY "Users read own profile"
ON public.profiles FOR SELECT TO authenticated
USING (id = auth.uid());

-- 5) Commandes : seul l'administrateur peut consulter/modifier les commandes.
-- La création client passe par la fonction RPC sécurisée ci-dessous.
DROP POLICY IF EXISTS "Admins read orders" ON public.orders;
CREATE POLICY "Admins read orders"
ON public.orders FOR SELECT TO authenticated
USING (public.is_food_market_admin());

DROP POLICY IF EXISTS "Admins update orders" ON public.orders;
CREATE POLICY "Admins update orders"
ON public.orders FOR UPDATE TO authenticated
USING (public.is_food_market_admin())
WITH CHECK (public.is_food_market_admin());

-- 6) Création de commande atomique : vérifie les stocks, calcule le total
-- côté serveur, réserve les quantités et enregistre la commande.
CREATE OR REPLACE FUNCTION public.place_food_market_order(
  p_customer_name text,
  p_phone text,
  p_address text,
  p_payment_method text,
  p_items jsonb
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_item jsonb;
  v_product public.products%ROWTYPE;
  v_qty integer;
  v_total integer := 0;
  v_items jsonb := '[]'::jsonb;
  v_order_id bigint;
BEGIN
  IF coalesce(trim(p_customer_name), '') = ''
     OR coalesce(trim(p_phone), '') = ''
     OR coalesce(trim(p_address), '') = '' THEN
    RAISE EXCEPTION 'Veuillez renseigner votre nom, téléphone et adresse.';
  END IF;

  IF jsonb_typeof(p_items) <> 'array' OR jsonb_array_length(p_items) = 0 THEN
    RAISE EXCEPTION 'Le panier est vide.';
  END IF;

  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_items) AS x(value)
    GROUP BY (value->>'id')
    HAVING count(*) > 1
  ) THEN
    RAISE EXCEPTION 'Le panier contient un produit en double.';
  END IF;

  -- Verrouille chaque produit pendant la vérification pour empêcher
  -- deux commandes de consommer simultanément le même stock.
  FOR v_item IN SELECT value FROM jsonb_array_elements(p_items)
  LOOP
    IF NOT (v_item ? 'id') OR NOT (v_item ? 'qty') THEN
      RAISE EXCEPTION 'Article de panier invalide.';
    END IF;
    v_qty := (v_item->>'qty')::integer;
    IF v_qty < 1 THEN RAISE EXCEPTION 'Quantité invalide.'; END IF;

    SELECT * INTO v_product
    FROM public.products
    WHERE id = (v_item->>'id')::bigint AND active = true
    FOR UPDATE;

    IF NOT FOUND THEN RAISE EXCEPTION 'Un produit du panier n’est plus disponible.'; END IF;
    IF v_product.stock < v_qty THEN
      RAISE EXCEPTION 'Stock insuffisant pour : %', v_product.name;
    END IF;

    v_total := v_total + (v_product.price * v_qty);
    v_items := v_items || jsonb_build_array(jsonb_build_object(
      'id', v_product.id,
      'name', v_product.name,
      'price', v_product.price,
      'qty', v_qty
    ));
  END LOOP;

  -- Décrémente les stocks après validation de tous les articles.
  FOR v_item IN SELECT value FROM jsonb_array_elements(v_items)
  LOOP
    UPDATE public.products
    SET stock = stock - (v_item->>'qty')::integer
    WHERE id = (v_item->>'id')::bigint;
  END LOOP;

  INSERT INTO public.orders (
    user_id, customer_name, phone, address,
    payment_method, items, total_amount, status
  ) VALUES (
    auth.uid(), trim(p_customer_name), trim(p_phone), trim(p_address),
    coalesce(nullif(trim(p_payment_method), ''), 'Paiement à la livraison'),
    v_items, v_total, 'En attente'
  )
  RETURNING id INTO v_order_id;

  RETURN v_order_id;
END;
$$;

REVOKE ALL ON FUNCTION public.place_food_market_order(text, text, text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.place_food_market_order(text, text, text, text, jsonb) TO anon, authenticated;

-- FIN : le site utilise la clé publique publishable. Ne jamais y mettre
-- une clé service_role. Les commandes ne déclenchent aucun paiement réel.
