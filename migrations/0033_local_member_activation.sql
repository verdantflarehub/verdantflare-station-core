-- Local member activation is separate from federated identity and MCP issuance.
CREATE TABLE station.local_member_activations (
    user_id uuid PRIMARY KEY REFERENCES station.users(user_id),
    organization_id uuid NOT NULL REFERENCES station.organizations(organization_id),
    created_by uuid NOT NULL REFERENCES station.users(user_id),
    creation_key uuid NOT NULL,
    activation_hash bytea NOT NULL CHECK (octet_length(activation_hash) = 32),
    expires_at timestamptz NOT NULL,
    activated_at timestamptz,
    revoked_at timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (user_id, organization_id) REFERENCES station.memberships(user_id, organization_id),
    UNIQUE (organization_id, creation_key),
    CHECK (expires_at > created_at)
);
CREATE INDEX local_member_activations_org ON station.local_member_activations(organization_id, user_id);
