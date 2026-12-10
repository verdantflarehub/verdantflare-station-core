-- Studio account settings: Station-wide display name with optimistic revision,
-- and generic MCP credential metadata (display mask, last use, logical delete).
ALTER TABLE station.configuration
    ADD COLUMN display_name text NOT NULL DEFAULT '',
    ADD COLUMN revision bigint NOT NULL DEFAULT 1,
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE station.configuration ADD CONSTRAINT configuration_display_name_check
    CHECK (char_length(display_name) <= 64 AND btrim(display_name) = display_name AND display_name !~ '[\x00-\x1F\x7F]');
ALTER TABLE station.configuration ADD CONSTRAINT configuration_revision_check
    CHECK (revision > 0);

ALTER TABLE station.self_mcp_credentials DROP CONSTRAINT self_mcp_credentials_client_id_check;
ALTER TABLE station.self_mcp_credentials ADD CONSTRAINT self_mcp_credentials_client_id_check
    CHECK (client_id IN ('mcp', 'workbuddy', 'codex', 'antigravity'));
ALTER TABLE station.self_mcp_credentials ALTER COLUMN client_id SET DEFAULT 'mcp';

ALTER TABLE station.self_mcp_credentials
    ADD COLUMN token_prefix text NOT NULL DEFAULT '',
    ADD COLUMN last_used_at timestamptz,
    ADD COLUMN deleted_at timestamptz;
ALTER TABLE station.self_mcp_credentials ADD CONSTRAINT self_mcp_credentials_token_prefix_check
    CHECK (char_length(token_prefix) <= 24);

COMMENT ON COLUMN station.self_mcp_credentials.token_prefix IS
    'Display mask only (vfs_ + bullets + last four characters); never a usable bearer value.';
COMMENT ON COLUMN station.self_mcp_credentials.last_used_at IS
    'Last successful business authentication, throttled to one write per 60 seconds.';
COMMENT ON COLUMN station.self_mcp_credentials.deleted_at IS
    'Logical delete tombstone; still participates in creation_key replay and the 24h issuance quota.';
