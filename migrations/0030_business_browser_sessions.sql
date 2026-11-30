-- Separate browser identity storage. No administrator session or desktop bearer
-- is accepted here. Only the trusted single-use exchange may create a row.
CREATE TABLE station.business_browser_sessions (
    session_id uuid PRIMARY KEY,
    secret_hash bytea NOT NULL UNIQUE CHECK (octet_length(secret_hash) = 32),
    credential_kind text NOT NULL DEFAULT 'business_browser' CHECK (credential_kind = 'business_browser'),
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    organization_id uuid NOT NULL,
    subject_id uuid NOT NULL,
    mapping_id uuid NOT NULL REFERENCES station.external_identity_mappings(mapping_id),
    mapping_epoch bigint NOT NULL CHECK (mapping_epoch > 0),
    user_revocation_version bigint NOT NULL CHECK (user_revocation_version >= 0),
    subject_label text NOT NULL CHECK (length(subject_label) BETWEEN 1 AND 128),
    organization_label text NOT NULL CHECK (length(organization_label) BETWEEN 1 AND 128),
    provider_ref text NOT NULL CHECK (length(provider_ref) BETWEEN 1 AND 64),
    issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 256),
    recipient_client_ref text NOT NULL CHECK (length(recipient_client_ref) BETWEEN 1 AND 128),
    external_subject_ref text NOT NULL CHECK (length(external_subject_ref) BETWEEN 1 AND 256),
    center_user_ref text NOT NULL CHECK (length(center_user_ref) BETWEEN 1 AND 256),
    external_organization_ref text NOT NULL CHECK (length(external_organization_ref) BETWEEN 1 AND 256),
    authentication_ref text NOT NULL CHECK (length(authentication_ref) BETWEEN 1 AND 256),
    authentication_epoch bigint NOT NULL CHECK (authentication_epoch > 0),
    identity_revision text NOT NULL CHECK (length(identity_revision) BETWEEN 1 AND 256),
    handoff_event_ref text NOT NULL CHECK (length(handoff_event_ref) BETWEEN 1 AND 256),
    login_intent_id uuid NOT NULL UNIQUE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '8 hours'),
    last_seen_at timestamptz NOT NULL CHECK (last_seen_at >= created_at AND last_seen_at < expires_at),
    revoked_at timestamptz CHECK (revoked_at >= created_at),
    FOREIGN KEY (subject_id,organization_id) REFERENCES station.memberships(user_id,organization_id),
    UNIQUE(provider_ref,handoff_event_ref)
);
CREATE INDEX business_browser_sessions_member ON station.business_browser_sessions(station_id,organization_id,subject_id);

CREATE FUNCTION station.protect_business_browser_session() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'last_seen_at' - 'revoked_at') IS DISTINCT FROM
       (to_jsonb(OLD) - 'last_seen_at' - 'revoked_at')
       OR NEW.last_seen_at < OLD.last_seen_at
       OR (OLD.revoked_at IS NOT NULL AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
            OR NEW.last_seen_at IS DISTINCT FROM OLD.last_seen_at)) THEN
        RAISE EXCEPTION 'immutable or revoked business browser session' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_business_browser_session BEFORE UPDATE ON station.business_browser_sessions
    FOR EACH ROW EXECUTE FUNCTION station.protect_business_browser_session();

CREATE TABLE station.business_browser_events (
    event_id uuid PRIMARY KEY,
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    session_id uuid NOT NULL REFERENCES station.business_browser_sessions(session_id),
    action text NOT NULL CHECK (action IN ('session_established','session_revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER business_browser_events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON station.business_browser_events
    FOR EACH STATEMENT EXECUTE FUNCTION station.reject_audit_mutation();
