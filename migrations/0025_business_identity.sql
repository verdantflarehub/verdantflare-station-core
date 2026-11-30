-- Ordinary business membership does not relax any administrator session guard.
ALTER TABLE station.users
    ADD COLUMN identity_kind text NOT NULL DEFAULT 'local_password'
        CHECK (identity_kind IN ('local_password', 'federated')),
    ADD COLUMN provider_ref text,
    ADD COLUMN provider_subject_ref text,
    ALTER COLUMN password_hash DROP NOT NULL;

ALTER TABLE station.users ADD CONSTRAINT users_identity_credentials_check CHECK (
    (identity_kind = 'local_password' AND password_hash IS NOT NULL
        AND provider_ref IS NULL AND provider_subject_ref IS NULL)
    OR
    (identity_kind = 'federated' AND password_hash IS NULL
        AND provider_ref IS NOT NULL AND provider_subject_ref IS NOT NULL
        AND length(provider_ref) BETWEEN 1 AND 64
        AND length(provider_subject_ref) BETWEEN 1 AND 256)
);
CREATE UNIQUE INDEX users_federated_subject
    ON station.users(provider_ref, provider_subject_ref)
    WHERE identity_kind = 'federated';

CREATE FUNCTION station.protect_user_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.identity_kind IS DISTINCT FROM OLD.identity_kind
       OR NEW.provider_ref IS DISTINCT FROM OLD.provider_ref
       OR NEW.provider_subject_ref IS DISTINCT FROM OLD.provider_subject_ref THEN
        RAISE EXCEPTION 'immutable user identity' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_user_identity BEFORE UPDATE ON station.users
    FOR EACH ROW EXECUTE FUNCTION station.protect_user_identity();

ALTER TABLE station.memberships DROP CONSTRAINT memberships_role_check;
ALTER TABLE station.memberships ADD CONSTRAINT memberships_role_check
    CHECK (role IN ('admin', 'member'));
CREATE FUNCTION station.protect_federated_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.role = 'admin' AND EXISTS (
        SELECT 1 FROM station.users WHERE user_id = NEW.user_id AND identity_kind = 'federated'
    ) THEN
        RAISE EXCEPTION 'federated business identity cannot administer Station' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_federated_membership BEFORE INSERT OR UPDATE ON station.memberships
    FOR EACH ROW EXECUTE FUNCTION station.protect_federated_membership();

CREATE TABLE station.external_identity_mappings (
    mapping_id uuid PRIMARY KEY,
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    provider_ref text NOT NULL CHECK (length(provider_ref) BETWEEN 1 AND 64),
    external_subject_ref text NOT NULL CHECK (length(external_subject_ref) BETWEEN 1 AND 256),
    external_organization_ref text NOT NULL CHECK (length(external_organization_ref) BETWEEN 1 AND 256),
    directory_revision text NOT NULL CHECK (length(directory_revision) BETWEEN 1 AND 256),
    local_user_id uuid NOT NULL,
    local_organization_id uuid NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    mapping_epoch bigint NOT NULL DEFAULT 1 CHECK (mapping_epoch > 0),
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    FOREIGN KEY (local_user_id, local_organization_id)
        REFERENCES station.memberships(user_id, organization_id),
    CHECK (active = (revoked_at IS NULL))
);
CREATE UNIQUE INDEX external_mappings_active_subject
    ON station.external_identity_mappings(station_id, local_organization_id, provider_ref, external_subject_ref)
    WHERE active;
CREATE UNIQUE INDEX external_mappings_active_member
    ON station.external_identity_mappings(station_id, local_organization_id, provider_ref, local_user_id)
    WHERE active;

CREATE FUNCTION station.protect_external_mapping() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (
        NEW.mapping_id IS DISTINCT FROM OLD.mapping_id
        OR NEW.station_id IS DISTINCT FROM OLD.station_id
        OR NEW.provider_ref IS DISTINCT FROM OLD.provider_ref
        OR NEW.external_subject_ref IS DISTINCT FROM OLD.external_subject_ref
        OR NEW.external_organization_ref IS DISTINCT FROM OLD.external_organization_ref
        OR NEW.local_user_id IS DISTINCT FROM OLD.local_user_id
        OR NEW.local_organization_id IS DISTINCT FROM OLD.local_organization_id
        OR (NOT OLD.active AND NEW.active)
        OR NEW.mapping_epoch < OLD.mapping_epoch OR NEW.revision < OLD.revision
    ) THEN
        RAISE EXCEPTION 'immutable or revoked external mapping' USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM station.users u JOIN station.memberships m USING(user_id)
        WHERE u.user_id = NEW.local_user_id AND m.organization_id = NEW.local_organization_id
          AND u.identity_kind = 'federated' AND u.provider_ref = NEW.provider_ref
          AND u.provider_subject_ref = NEW.external_subject_ref AND m.role = 'member'
    ) THEN
        RAISE EXCEPTION 'external mapping subject mismatch' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER protect_external_mapping BEFORE INSERT OR UPDATE ON station.external_identity_mappings
    FOR EACH ROW EXECUTE FUNCTION station.protect_external_mapping();

CREATE TABLE station.business_identity_operations (
    organization_id uuid NOT NULL,
    actor_user_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('provision_member', 'create_mapping', 'revoke_mapping', 'disable_member')),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    result jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, actor_user_id, action, idempotency_key),
    FOREIGN KEY (actor_user_id, organization_id) REFERENCES station.memberships(user_id, organization_id)
);

CREATE TABLE station.identity_mapping_invalidations (
    event_id uuid PRIMARY KEY,
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    mapping_id uuid NOT NULL REFERENCES station.external_identity_mappings(mapping_id),
    mapping_epoch bigint NOT NULL CHECK (mapping_epoch > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    applied_at timestamptz,
    UNIQUE (mapping_id, mapping_epoch)
);

ALTER TABLE station.audit_events
    ADD COLUMN identity_target_kind text,
    ADD COLUMN identity_target_id uuid,
    ADD COLUMN identity_reason_code text,
    ADD COLUMN before_identity_revision bigint,
    ADD COLUMN after_identity_revision bigint,
    ADD CONSTRAINT audit_identity_target_check CHECK (
        (identity_target_kind IS NULL AND identity_target_id IS NULL
            AND identity_reason_code IS NULL AND before_identity_revision IS NULL
            AND after_identity_revision IS NULL)
        OR
        (identity_target_kind IS NOT NULL AND identity_target_id IS NOT NULL AND identity_reason_code IS NOT NULL AND (
            (identity_target_kind = 'business_member' AND before_identity_revision IS NULL
                AND after_identity_revision IS NULL)
            OR
            (identity_target_kind = 'external_mapping' AND before_identity_revision IS NOT NULL
                AND after_identity_revision IS NOT NULL AND before_identity_revision >= 0
                AND after_identity_revision > 0)
        ))
    );
