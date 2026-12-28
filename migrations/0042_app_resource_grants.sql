CREATE TABLE station.app_resource_grants (
    installation_id uuid NOT NULL REFERENCES station.app_installations(installation_id),
    permission text NOT NULL CHECK (permission = 'database'),
    scope text NOT NULL CHECK (scope = 'own.readwrite'),
    granted_by uuid NOT NULL REFERENCES station.users(user_id),
    granted_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    PRIMARY KEY (installation_id, permission)
);

-- Preserve existing operators only when their dedicated role and schema actually exist.
INSERT INTO station.app_resource_grants (installation_id, permission, scope, granted_by)
SELECT i.installation_id, 'database', 'own.readwrite', i.created_by
FROM station.app_installations i
JOIN pg_roles r ON r.rolname::text = 'app_' || replace(i.app_id, '-', '_')
JOIN pg_namespace n ON n.nspname = r.rolname AND n.nspowner = r.oid
WHERE i.state <> 'removed' AND i.app_id ~ '^[a-z0-9][a-z0-9-]{0,58}$' AND r.rolcanlogin;
