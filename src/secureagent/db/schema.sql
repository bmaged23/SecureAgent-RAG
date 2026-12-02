DROP TABLE IF EXISTS units, orders, customers CASCADE;
CREATE TABLE customers (customer_id text PRIMARY KEY, tenant_id text NOT NULL, name text, email text, tier text);
CREATE TABLE orders (order_id text PRIMARY KEY, customer_id text NOT NULL REFERENCES customers, tenant_id text NOT NULL,
  product text, status text, amount numeric(10,2), order_date date);
CREATE TABLE units (
  doc_id text PRIMARY KEY, parent_id text NOT NULL, title text, body text NOT NULL,
  tenant_id text NOT NULL, owner_id text NOT NULL, classification text NOT NULL, source text NOT NULL,
  integrity text NOT NULL, allowed_roles text[] NOT NULL, allowed_destinations text[] NOT NULL,
  content_hash text NOT NULL, canary text NOT NULL DEFAULT '',
  tsv tsvector GENERATED ALWAYS AS (to_tsvector('english', coalesce(title,'') || ' ' || body)) STORED);
