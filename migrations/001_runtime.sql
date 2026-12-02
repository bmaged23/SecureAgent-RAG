CREATE TABLE IF NOT EXISTS thread_owners (
  thread_key text PRIMARY KEY, tenant_id text NOT NULL, user_id text NOT NULL, created_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS simulated_actions (
  action_id bigserial PRIMARY KEY, tenant_id text NOT NULL, user_id text NOT NULL, order_id text NOT NULL,
  action text NOT NULL, reason text, action_hash text NOT NULL, simulated boolean NOT NULL DEFAULT true,
  created_at timestamptz DEFAULT now());
