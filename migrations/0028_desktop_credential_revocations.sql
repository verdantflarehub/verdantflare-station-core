-- Credential facts only. Studio remains the sole connection authority.
CREATE TABLE station.desktop_credential_epochs (
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    connection_id uuid NOT NULL,
    revoked_through_epoch bigint NOT NULL DEFAULT 0 CHECK (revoked_through_epoch >= 0),
    PRIMARY KEY (station_id, connection_id)
);
CREATE FUNCTION station.protect_desktop_credential_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.station_id IS DISTINCT FROM OLD.station_id
       OR NEW.connection_id IS DISTINCT FROM OLD.connection_id
       OR NEW.revoked_through_epoch < OLD.revoked_through_epoch THEN
        RAISE EXCEPTION 'immutable desktop credential epoch' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_desktop_credential_epoch BEFORE UPDATE ON station.desktop_credential_epochs
    FOR EACH ROW EXECUTE FUNCTION station.protect_desktop_credential_epoch();

CREATE TABLE station.desktop_credentials (
    credential_id uuid PRIMARY KEY,
    credential_kind text NOT NULL DEFAULT 'business_mcp' CHECK (credential_kind = 'business_mcp'),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    station_id uuid NOT NULL,
    connection_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    subject_id uuid NOT NULL,
    mapping_id uuid NOT NULL REFERENCES station.external_identity_mappings(mapping_id),
    mapping_epoch bigint NOT NULL CHECK (mapping_epoch > 0),
    client_id text NOT NULL REFERENCES station.desktop_oauth_clients(client_id),
    device_id text NOT NULL CHECK (device_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    host_product_id text NOT NULL CHECK (host_product_id IN ('codex','claude','antigravity','workbuddy','deepseek')),
    scope_id text NOT NULL CHECK (scope_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    resource text NOT NULL CHECK (length(resource) BETWEEN 1 AND 4096),
    connection_revision bigint NOT NULL CHECK (connection_revision > 0),
    authorization_epoch bigint NOT NULL CHECK (authorization_epoch > 0),
    user_revocation_version bigint NOT NULL CHECK (user_revocation_version >= 0),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '8 hours'),
    state text NOT NULL CHECK (state IN ('current','replacement','revoked')),
    revoked_at timestamptz,
    FOREIGN KEY (station_id, connection_id) REFERENCES station.desktop_credential_epochs(station_id, connection_id),
    FOREIGN KEY (subject_id, organization_id) REFERENCES station.memberships(user_id, organization_id),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX desktop_credentials_current ON station.desktop_credentials(station_id, connection_id) WHERE state='current';
CREATE UNIQUE INDEX desktop_credentials_replacement ON station.desktop_credentials(station_id, connection_id) WHERE state='replacement';
CREATE INDEX desktop_credentials_connection_epoch ON station.desktop_credentials(station_id, connection_id, authorization_epoch);

CREATE FUNCTION station.protect_desktop_credential() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE floor bigint;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (to_jsonb(NEW) - 'state' - 'revoked_at') IS DISTINCT FROM (to_jsonb(OLD) - 'state' - 'revoked_at')
           OR (OLD.state = 'revoked' AND NEW IS DISTINCT FROM OLD)
           OR (OLD.state = 'current' AND NEW.state = 'replacement') THEN
            RAISE EXCEPTION 'immutable desktop credential binding' USING ERRCODE = '23514';
        END IF;
    END IF;
    IF NEW.state <> 'revoked' THEN
        SELECT revoked_through_epoch INTO floor FROM station.desktop_credential_epochs
        WHERE station_id=NEW.station_id AND connection_id=NEW.connection_id FOR SHARE;
        IF NOT FOUND OR NEW.authorization_epoch <= floor THEN
            RAISE EXCEPTION 'revoked desktop credential epoch' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_desktop_credential BEFORE INSERT OR UPDATE ON station.desktop_credentials
    FOR EACH ROW EXECUTE FUNCTION station.protect_desktop_credential();

CREATE TABLE station.desktop_credential_revocations (
    operation_id uuid PRIMARY KEY,
    station_id uuid NOT NULL,
    connection_id uuid NOT NULL,
    authorization_epoch bigint NOT NULL CHECK (authorization_epoch > 0),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (station_id, connection_id) REFERENCES station.desktop_credential_epochs(station_id, connection_id)
);
-- Revocation audit stays independent of administrator sessions and user labels.
CREATE TABLE station.desktop_credential_audit (
    operation_id uuid PRIMARY KEY REFERENCES station.desktop_credential_revocations(operation_id),
    service_key_id text NOT NULL CHECK (length(service_key_id) BETWEEN 1 AND 64),
    action text NOT NULL CHECK (action = 'revoke_connection'),
    committed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION station.protect_desktop_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'immutable desktop revocation fact' USING ERRCODE = '23514';
END;
$$;
CREATE TRIGGER protect_desktop_revocation BEFORE UPDATE OR DELETE ON station.desktop_credential_revocations
    FOR EACH ROW EXECUTE FUNCTION station.protect_desktop_revocation();
