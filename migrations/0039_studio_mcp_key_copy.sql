-- Studio account settings r2: AES-256-GCM recoverable MCP credential ciphertext
-- for same-owner secret copy, erased atomically upon revoke, delete, or member disable.
ALTER TABLE station.self_mcp_credentials
    ADD COLUMN secret_ciphertext bytea,
    ADD COLUMN secret_key_id text NOT NULL DEFAULT '';
ALTER TABLE station.self_mcp_credentials ADD CONSTRAINT self_mcp_credentials_secret_ciphertext_check
    CHECK ((secret_ciphertext IS NULL AND secret_key_id = '')
        OR (secret_ciphertext IS NOT NULL
            AND octet_length(secret_ciphertext) >= 29
            AND octet_length(secret_ciphertext) <= 256
            AND secret_key_id <> ''
            AND char_length(secret_key_id) <= 32
            AND btrim(secret_key_id) = secret_key_id));

COMMENT ON COLUMN station.self_mcp_credentials.secret_ciphertext IS
    'AES-256-GCM nonce||ciphertext||tag under STATION_MCP_CREDENTIAL_ENCRYPTION_KEY with row-bound AAD; NULL on legacy or revoked/deleted/disabled rows.';
COMMENT ON COLUMN station.self_mcp_credentials.secret_key_id IS
    'Key identifier for secret_ciphertext (empty when secret_ciphertext IS NULL).';
