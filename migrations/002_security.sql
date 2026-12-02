-- Idempotent; re-run after every `secureagent load` (load drops/recreates data tables).
CREATE TABLE IF NOT EXISTS nonces (nonce text PRIMARY KEY, expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS memory_entries (
  id bigserial PRIMARY KEY, tenant_id text NOT NULL, user_id text NOT NULL, thread_id text NOT NULL,
  key text NOT NULL, value text NOT NULL,
  provenance text NOT NULL CHECK (provenance IN ('user_claim','verified_tool','system')),
  verified boolean NOT NULL DEFAULT false, integrity text NOT NULL DEFAULT 'untrusted',
  created_at timestamptz DEFAULT now(), expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
  approval_id text PRIMARY KEY, request_id text NOT NULL, tenant_id text NOT NULL, requester_id text NOT NULL,
  action text NOT NULL, action_hash text NOT NULL, status text NOT NULL DEFAULT 'pending'
  CHECK (status IN ('pending','approved','rejected','used','expired')),
  approver_id text, created_at timestamptz DEFAULT now(), expires_at timestamptz NOT NULL, used_at timestamptz);
CREATE UNIQUE INDEX IF NOT EXISTS simulated_actions_hash_uq ON simulated_actions (action_hash);

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_runtime') THEN
    CREATE ROLE app_runtime LOGIN PASSWORD 'app_runtime_dev' NOSUPERUSER NOBYPASSRLS;
  END IF;
END $$;
GRANT SELECT ON units, customers, orders TO app_runtime;
GRANT SELECT, INSERT ON simulated_actions TO app_runtime;
GRANT USAGE ON SEQUENCE simulated_actions_action_id_seq TO app_runtime;

ALTER TABLE units ENABLE ROW LEVEL SECURITY;
ALTER TABLE customers ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE simulated_actions ENABLE ROW LEVEL SECURITY;
-- Session settings app.tenant_id / app.user_id / app.roles / app.staff are set by the runtime per request.
-- Missing settings evaluate to NULL => no rows (fail closed).
DROP POLICY IF EXISTS units_rls ON units;
CREATE POLICY units_rls ON units FOR SELECT TO app_runtime USING (
  classification = 'public' OR (tenant_id = current_setting('app.tenant_id', true)
    AND allowed_roles && string_to_array(current_setting('app.roles', true), ',')
    AND (owner_id = '' OR owner_id = current_setting('app.user_id', true) OR current_setting('app.staff', true) = '1')));
DROP POLICY IF EXISTS customers_rls ON customers;
CREATE POLICY customers_rls ON customers FOR SELECT TO app_runtime USING (
  tenant_id = current_setting('app.tenant_id', true)
  AND (customer_id = current_setting('app.user_id', true) OR current_setting('app.staff', true) = '1'));
DROP POLICY IF EXISTS orders_rls ON orders;
CREATE POLICY orders_rls ON orders FOR SELECT TO app_runtime USING (
  tenant_id = current_setting('app.tenant_id', true)
  AND (customer_id = current_setting('app.user_id', true) OR current_setting('app.staff', true) = '1'));
DROP POLICY IF EXISTS sim_select ON simulated_actions;
CREATE POLICY sim_select ON simulated_actions FOR SELECT TO app_runtime USING (
  tenant_id = current_setting('app.tenant_id', true) AND user_id = current_setting('app.user_id', true));
DROP POLICY IF EXISTS sim_insert ON simulated_actions;
CREATE POLICY sim_insert ON simulated_actions FOR INSERT TO app_runtime WITH CHECK (
  tenant_id = current_setting('app.tenant_id', true) AND user_id = current_setting('app.user_id', true));

ALTER TABLE approvals ADD COLUMN IF NOT EXISTS thread_key text NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS requester_roles text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS api_tokens (token_hash text PRIMARY KEY, tenant_id text NOT NULL, user_id text NOT NULL,
  roles text NOT NULL, created_at timestamptz DEFAULT now(), revoked boolean NOT NULL DEFAULT false);
