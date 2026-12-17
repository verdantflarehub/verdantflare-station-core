-- Each confirmed request produces at most one code and one credential family.
-- The family becomes an active connection only at successful code exchange.
CREATE TABLE station.mcp_oauth_clients (
 client_id uuid PRIMARY KEY,
 issuer text NOT NULL,
 redirect_uri text NOT NULL,
 client_name text NOT NULL CHECK (octet_length(client_name) <= 128),
 persistent boolean NOT NULL,
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX mcp_oauth_clients_age ON station.mcp_oauth_clients (registered_at);

CREATE TABLE station.mcp_oauth_grants (
 grant_id uuid PRIMARY KEY,
 request_id uuid NOT NULL UNIQUE,
 client_id uuid NOT NULL REFERENCES station.mcp_oauth_clients,
 user_id uuid NOT NULL REFERENCES station.users,
 organization_id uuid NOT NULL REFERENCES station.organizations,
 revocation_version bigint NOT NULL,
 resource text NOT NULL,
 redirect_uri text NOT NULL,
 code_hash bytea UNIQUE NOT NULL CHECK (octet_length(code_hash)=32),
 challenge text NOT NULL,
 persistent boolean NOT NULL,
 code_until timestamptz NOT NULL,
 issued_at timestamptz,
 valid_until timestamptz,
 absolute_until timestamptz,
 generation bigint NOT NULL DEFAULT 0,
 revoked_at timestamptz,
 FOREIGN KEY (user_id,organization_id) REFERENCES station.memberships(user_id,organization_id),
 CHECK ((generation=0 AND issued_at IS NULL AND valid_until IS NULL AND absolute_until IS NULL)
     OR (generation>0 AND issued_at IS NOT NULL AND valid_until IS NOT NULL AND absolute_until IS NOT NULL AND valid_until<=absolute_until))
);
CREATE INDEX mcp_oauth_owner ON station.mcp_oauth_grants (user_id,organization_id,issued_at);
CREATE INDEX mcp_oauth_by_client ON station.mcp_oauth_grants (client_id);

CREATE TABLE station.mcp_oauth_tokens (
 grant_id uuid NOT NULL REFERENCES station.mcp_oauth_grants ON DELETE CASCADE,
 generation bigint NOT NULL CHECK (generation>0),
 access_hash bytea NOT NULL UNIQUE CHECK (octet_length(access_hash)=32),
 refresh_hash bytea UNIQUE CHECK (octet_length(refresh_hash)=32),
 salt bytea NOT NULL CHECK (octet_length(salt)=32),
 issued_at timestamptz NOT NULL,
 access_until timestamptz NOT NULL,
 PRIMARY KEY (grant_id,generation)
);

-- A later reactivation must never re-enable a code or a credential family.
CREATE FUNCTION station.disable_mcp_oauth_grants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'memberships' THEN
        UPDATE station.mcp_oauth_grants SET revoked_at=clock_timestamp()
        WHERE user_id=NEW.user_id AND organization_id=NEW.organization_id AND revoked_at IS NULL;
    ELSIF TG_TABLE_NAME = 'users' THEN
        UPDATE station.mcp_oauth_grants SET revoked_at=clock_timestamp()
        WHERE user_id=NEW.user_id AND revoked_at IS NULL;
    ELSE
        UPDATE station.mcp_oauth_grants SET revoked_at=clock_timestamp()
        WHERE organization_id=NEW.organization_id AND revoked_at IS NULL;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER revoke_member_oauth AFTER UPDATE OF active ON station.memberships
    FOR EACH ROW WHEN (OLD.active AND NOT NEW.active)
    EXECUTE FUNCTION station.disable_mcp_oauth_grants();
CREATE TRIGGER revoke_user_oauth AFTER UPDATE OF status,revocation_version ON station.users
    FOR EACH ROW WHEN (NEW.status='disabled' OR NEW.revocation_version<>OLD.revocation_version)
    EXECUTE FUNCTION station.disable_mcp_oauth_grants();
CREATE TRIGGER revoke_org_oauth AFTER UPDATE OF status ON station.organizations
    FOR EACH ROW WHEN (NEW.status='disabled' AND OLD.status='active')
    EXECUTE FUNCTION station.disable_mcp_oauth_grants();

-- One database per station. Never retain an IP address in registration history.
CREATE TABLE station.mcp_oauth_registration_attempts (
 source_key bytea NOT NULL CHECK(octet_length(source_key)=32),
 attempted_at timestamptz NOT NULL
);
CREATE INDEX mcp_oauth_rate_source ON station.mcp_oauth_registration_attempts(source_key,attempted_at);
CREATE INDEX mcp_oauth_rate_age ON station.mcp_oauth_registration_attempts(attempted_at);

-- No browser secret, state, proof, or plaintext request in storage.
CREATE TABLE station.mcp_oauth_requests (
 request_id uuid PRIMARY KEY,
 client_id uuid NOT NULL REFERENCES station.mcp_oauth_clients,
 ciphertext bytea NOT NULL,
 expires_at timestamptz NOT NULL,
 session_id uuid REFERENCES station.sessions,
 proof_hash bytea CHECK(octet_length(proof_hash)=32),
 policy_version bigint
);
CREATE INDEX mcp_oauth_pending_expiry ON station.mcp_oauth_requests(expires_at);
CREATE INDEX mcp_oauth_pending_client ON station.mcp_oauth_requests(client_id);
ALTER TABLE station.mcp_oauth_grants ADD COLUMN last_used_at timestamptz,
 ADD COLUMN revoke_operation uuid,
 ADD COLUMN revision bigint NOT NULL DEFAULT 1;
CREATE UNIQUE INDEX mcp_oauth_revoke_operation ON station.mcp_oauth_grants(user_id,organization_id,revoke_operation);
