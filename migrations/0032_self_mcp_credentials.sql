ALTER TABLE station.sessions DROP CONSTRAINT sessions_credential_kind_check;
ALTER TABLE station.sessions ADD CONSTRAINT sessions_credential_kind_check
    CHECK (credential_kind IN ('session', 'mcp', 'self_mcp'));

ALTER TABLE station.sessions ADD CONSTRAINT sessions_owner_unique
    UNIQUE (session_id, user_id, organization_id);

CREATE TABLE station.self_mcp_credentials (
    credential_id uuid PRIMARY KEY REFERENCES station.sessions(session_id),
    user_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    client_id text NOT NULL CHECK (client_id IN ('workbuddy', 'codex', 'antigravity')),
    creation_key uuid NOT NULL,
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (user_id, organization_id) REFERENCES station.memberships(user_id, organization_id),
    FOREIGN KEY (credential_id, user_id, organization_id)
        REFERENCES station.sessions(session_id, user_id, organization_id),
    UNIQUE (user_id, organization_id, creation_key)
);
CREATE INDEX self_mcp_credentials_owner
    ON station.self_mcp_credentials(user_id, organization_id, credential_id);

COMMENT ON TABLE station.self_mcp_credentials IS
    'Metadata only. Opaque credentials use station.sessions hashes; secrets are never persisted.';
