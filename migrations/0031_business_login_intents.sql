CREATE TABLE station.business_login_intents (
    intent_id uuid PRIMARY KEY,
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    organization_id uuid NOT NULL REFERENCES station.organizations(organization_id),
    provider_ref text NOT NULL CHECK (length(provider_ref) BETWEEN 1 AND 64),
    issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 256),
    recipient_client_ref text NOT NULL CHECK (length(recipient_client_ref) BETWEEN 1 AND 128),
    external_organization_ref text NOT NULL CHECK (length(external_organization_ref) BETWEEN 1 AND 256),
    callback_ref text NOT NULL CHECK (length(callback_ref) BETWEEN 1 AND 128),
    context_sha256 text NOT NULL CHECK (context_sha256 ~ '^[0-9a-f]{64}$'),
    browser_binding_hash bytea NOT NULL CHECK (octet_length(browser_binding_hash) = 32),
    nonce_value text CHECK (length(nonce_value) = 43),
    nonce_hash bytea NOT NULL CHECK (octet_length(nonce_hash) = 32),
    exchange_id uuid NOT NULL UNIQUE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '5 minutes'),
    request_ref text CHECK (length(request_ref) BETWEEN 1 AND 256),
    request_hash bytea CHECK (octet_length(request_hash) = 32),
    request_expires_at timestamptz CHECK (request_expires_at > created_at AND request_expires_at <= expires_at),
    handoff_ref text CHECK (length(handoff_ref) BETWEEN 1 AND 256),
    handoff_hash bytea CHECK (octet_length(handoff_hash) = 32),
    state text NOT NULL DEFAULT 'registering' CHECK (state IN ('registering','pending','exchanging','consumed','cancelled','expired')),
    session_id uuid UNIQUE REFERENCES station.business_browser_sessions(session_id),
    consumed_at timestamptz,
    CHECK ((state = 'consumed') = (session_id IS NOT NULL)),
    CHECK ((state = 'consumed') = (consumed_at IS NOT NULL)),
    CHECK ((state IN ('registering','pending','exchanging')) = (nonce_value IS NOT NULL)),
    CHECK (
        (state='registering' AND request_ref IS NULL AND request_hash IS NULL AND request_expires_at IS NULL
            AND handoff_ref IS NULL AND handoff_hash IS NULL)
        OR (state='pending' AND request_ref IS NOT NULL AND request_hash IS NOT NULL AND request_expires_at IS NOT NULL
            AND handoff_ref IS NULL AND handoff_hash IS NULL)
        OR (state='exchanging' AND request_ref IS NOT NULL AND request_hash IS NOT NULL AND request_expires_at IS NOT NULL
            AND handoff_ref IS NOT NULL AND handoff_hash IS NOT NULL)
        OR (state='consumed' AND request_ref IS NULL AND request_hash IS NOT NULL AND request_expires_at IS NOT NULL
            AND handoff_ref IS NULL AND handoff_hash IS NOT NULL)
        OR (state IN ('cancelled','expired') AND request_ref IS NULL AND handoff_ref IS NULL)
    )
);
CREATE INDEX business_login_intents_expiry ON station.business_login_intents(station_id,expires_at)
    WHERE state IN ('registering','pending','exchanging');

CREATE FUNCTION station.protect_business_login_intent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - ARRAY['state','nonce_value','request_ref','request_hash','request_expires_at',
        'handoff_ref','handoff_hash','session_id','consumed_at']) IS DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['state','nonce_value','request_ref','request_hash','request_expires_at',
        'handoff_ref','handoff_hash','session_id','consumed_at'])
       OR NOT ((OLD.state='registering' AND NEW.state='pending')
           OR (OLD.state='pending' AND NEW.state='exchanging')
           OR (OLD.state='exchanging' AND NEW.state='consumed')
           OR (OLD.state IN ('registering','pending','exchanging') AND NEW.state IN ('cancelled','expired')))
       OR (NEW.state IN ('registering','pending','exchanging') AND NEW.nonce_value IS DISTINCT FROM OLD.nonce_value)
       OR (OLD.request_hash IS NOT NULL AND (NEW.request_hash IS DISTINCT FROM OLD.request_hash
           OR NEW.request_expires_at IS DISTINCT FROM OLD.request_expires_at))
       OR (NEW.state IN ('pending','exchanging') AND OLD.request_ref IS NOT NULL AND NEW.request_ref IS DISTINCT FROM OLD.request_ref)
       OR (OLD.handoff_hash IS NOT NULL AND NEW.handoff_hash IS DISTINCT FROM OLD.handoff_hash)
       OR (NEW.state='exchanging' AND OLD.handoff_ref IS NOT NULL AND NEW.handoff_ref IS DISTINCT FROM OLD.handoff_ref) THEN
        RAISE EXCEPTION 'immutable or consumed business login intent' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_business_login_intent BEFORE UPDATE ON station.business_login_intents
    FOR EACH ROW EXECUTE FUNCTION station.protect_business_login_intent();
CREATE TRIGGER business_login_intents_retain_terminal BEFORE DELETE OR TRUNCATE ON station.business_login_intents
    FOR EACH STATEMENT EXECUTE FUNCTION station.reject_audit_mutation();

ALTER TABLE station.business_browser_sessions
    ADD COLUMN delivery_state text NOT NULL DEFAULT 'active' CHECK (delivery_state IN ('pending_delivery','active')),
    ADD COLUMN delivery_expires_at timestamptz,
    ADD COLUMN activated_at timestamptz DEFAULT clock_timestamp();
ALTER TABLE station.business_browser_sessions ADD CONSTRAINT business_browser_delivery_check CHECK (
    (delivery_state='pending_delivery' AND activated_at IS NULL AND delivery_expires_at IS NOT NULL AND delivery_expires_at > created_at
        AND delivery_expires_at <= created_at + interval '1 minute' AND delivery_expires_at <= expires_at)
    OR (delivery_state='active' AND activated_at IS NOT NULL AND activated_at >= created_at
        AND (delivery_expires_at IS NULL OR activated_at <= delivery_expires_at))
);
CREATE OR REPLACE FUNCTION station.protect_business_browser_session() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - ARRAY['last_seen_at','revoked_at','delivery_state','activated_at']) IS DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['last_seen_at','revoked_at','delivery_state','activated_at'])
       OR NEW.last_seen_at < OLD.last_seen_at
       OR (OLD.revoked_at IS NOT NULL AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
            OR NEW.last_seen_at IS DISTINCT FROM OLD.last_seen_at OR NEW.delivery_state IS DISTINCT FROM OLD.delivery_state
            OR NEW.activated_at IS DISTINCT FROM OLD.activated_at))
       OR (OLD.delivery_state='active' AND (NEW.delivery_state IS DISTINCT FROM OLD.delivery_state
            OR NEW.activated_at IS DISTINCT FROM OLD.activated_at))
       OR (OLD.delivery_state='pending_delivery' AND NEW.delivery_state='active'
            AND (OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NOT NULL
                OR NEW.activated_at > clock_timestamp() OR NEW.activated_at > OLD.delivery_expires_at)) THEN
        RAISE EXCEPTION 'immutable or revoked business browser session' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
