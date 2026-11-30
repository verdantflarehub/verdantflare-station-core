ALTER TABLE station.desktop_credential_epochs
    ADD COLUMN grant_generation bigint NOT NULL DEFAULT 0 CHECK (grant_generation >= 0);
CREATE OR REPLACE FUNCTION station.protect_desktop_credential_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.station_id IS DISTINCT FROM OLD.station_id
       OR NEW.connection_id IS DISTINCT FROM OLD.connection_id
       OR NEW.revoked_through_epoch < OLD.revoked_through_epoch
       OR NEW.grant_generation < OLD.grant_generation THEN
        RAISE EXCEPTION 'immutable desktop credential epoch' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

-- Internal association only; it is not a browser secret or an authentication API.
ALTER TABLE station.desktop_credentials ADD COLUMN browser_session_id uuid;

CREATE TABLE station.desktop_oauth_authorizations (
    authorization_request_id uuid PRIMARY KEY,
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    connection_id uuid NOT NULL,
    client_id text NOT NULL REFERENCES station.desktop_oauth_clients(client_id),
    browser_session_id uuid NOT NULL,
    identity_snapshot jsonb NOT NULL CHECK (jsonb_typeof(identity_snapshot) = 'object'),
    connection_snapshot jsonb NOT NULL CHECK (jsonb_typeof(connection_snapshot) = 'object'),
    protocol_snapshot jsonb NOT NULL CHECK (jsonb_typeof(protocol_snapshot) = 'object'),
    expected_generation bigint NOT NULL CHECK (expected_generation >= 0),
    csrf_hash bytea NOT NULL CHECK (octet_length(csrf_hash) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '5 minutes'),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','allowed','denied','consumed')),
    code_hash bytea UNIQUE CHECK (octet_length(code_hash) = 32),
    code_expires_at timestamptz,
    consumed_at timestamptz,
    FOREIGN KEY (station_id,connection_id) REFERENCES station.desktop_credential_epochs(station_id,connection_id),
    CHECK (
        (state IN ('pending','denied') AND code_hash IS NULL AND code_expires_at IS NULL AND consumed_at IS NULL)
        OR
        (state IN ('allowed','consumed') AND code_hash IS NOT NULL
            AND code_expires_at IS NOT NULL AND code_expires_at <= expires_at
            AND (state = 'consumed') = (consumed_at IS NOT NULL))
    )
);
CREATE INDEX desktop_oauth_authorizations_client ON station.desktop_oauth_authorizations(station_id,client_id,expires_at);
CREATE INDEX desktop_oauth_authorizations_connection ON station.desktop_oauth_authorizations(station_id,connection_id,code_expires_at) WHERE state='allowed';

CREATE FUNCTION station.protect_desktop_authorization() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'state' - 'code_hash' - 'code_expires_at' - 'consumed_at')
        IS DISTINCT FROM (to_jsonb(OLD) - 'state' - 'code_hash' - 'code_expires_at' - 'consumed_at')
       OR NOT ((OLD.state='pending' AND NEW.state IN ('allowed','denied'))
               OR (OLD.state='allowed' AND NEW.state='consumed'
                   AND NEW.code_hash=OLD.code_hash AND NEW.code_expires_at=OLD.code_expires_at)) THEN
        RAISE EXCEPTION 'immutable desktop authorization' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_desktop_authorization BEFORE UPDATE ON station.desktop_oauth_authorizations
    FOR EACH ROW EXECUTE FUNCTION station.protect_desktop_authorization();

CREATE TABLE station.desktop_oauth_events (
    event_id uuid PRIMARY KEY,
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    authorization_request_id uuid REFERENCES station.desktop_oauth_authorizations(authorization_request_id),
    credential_id uuid REFERENCES station.desktop_credentials(credential_id),
    action text NOT NULL CHECK (action IN ('authorization_started','authorization_allowed','authorization_denied','credential_issued','credential_revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER desktop_oauth_events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON station.desktop_oauth_events
    FOR EACH STATEMENT EXECUTE FUNCTION station.reject_audit_mutation();
