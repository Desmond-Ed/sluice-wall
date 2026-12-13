CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS mcp_servers (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug TEXT UNIQUE NOT NULL,
  upstream_url TEXT NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS pinned_tools (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  server_slug TEXT NOT NULL REFERENCES mcp_servers(slug) ON DELETE CASCADE,
  tool_name TEXT NOT NULL,
  schema_hash CHAR(64) NOT NULL,
  status TEXT NOT NULL DEFAULT 'PINNED', -- 'PINNED' | 'QUARANTINED'
  last_description_preview TEXT NOT NULL DEFAULT '',
  pinned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (server_slug, tool_name)
);

CREATE TABLE IF NOT EXISTS policy_bundles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT UNIQUE NOT NULL,
  bundle_json JSONB NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT false,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  seq BIGSERIAL UNIQUE NOT NULL,
  server_slug TEXT NOT NULL,
  mcp_method TEXT NOT NULL,
  tool_name TEXT,
  decision TEXT NOT NULL,
  threat_category TEXT,
  rule_id TEXT,
  args_digest_sha256 CHAR(64) NOT NULL,
  findings TEXT[] NOT NULL DEFAULT '{}',
  latency_ms INT NOT NULL DEFAULT 0,
  prev_hash CHAR(64) NOT NULL,
  entry_hash CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_seq ON audit_events (seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_decision ON audit_events (decision, created_at DESC);
