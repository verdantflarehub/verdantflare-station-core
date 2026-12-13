-- Station GPU exclusive card holds (time-slot leases).
-- A hold reserves one physical card for one holder app over a time window. It runs no
-- workload itself: the holder's pods still use ordinary gpu_resource_leases, whose
-- bind/heartbeat/reclaim rules are unchanged. Additive only; older binaries ignore it.
CREATE TABLE station.gpu_card_holds (
    hold_id uuid PRIMARY KEY,
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    node_uid text NOT NULL CHECK (length(node_uid) BETWEEN 1 AND 128),
    gpu_uuid text NOT NULL CHECK (length(gpu_uuid) BETWEEN 1 AND 128),
    preferred_gpu_uuid text NOT NULL DEFAULT '' CHECK (length(preferred_gpu_uuid) <= 128),
    holder_app_id text NOT NULL CHECK (length(holder_app_id) BETWEEN 1 AND 128),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
    purpose text NOT NULL DEFAULT '' CHECK (length(purpose) <= 200),
    requested_by text NOT NULL DEFAULT '' CHECK (length(requested_by) <= 128),
    created_by_admin boolean NOT NULL DEFAULT false,
    config_key text NOT NULL DEFAULT '' CHECK (length(config_key) <= 256),
    start_at timestamptz NOT NULL,
    deadline_at timestamptz,
    budget_mib bigint NOT NULL CHECK (budget_mib > 0),
    budget_measured boolean NOT NULL DEFAULT false,
    observed_peak_mib bigint CHECK (observed_peak_mib IS NULL OR observed_peak_mib >= 0),
    state text NOT NULL CHECK (state IN (
        'scheduled', 'waiting', 'active', 'ending', 'closed', 'failed', 'cancelled'
    )),
    blocking_reason text NOT NULL DEFAULT 'none' CHECK (length(blocking_reason) <= 64),
    end_reason text NOT NULL DEFAULT '' CHECK (length(end_reason) <= 64),
    activated_at timestamptz,
    ended_at timestamptz,
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (deadline_at IS NULL OR deadline_at > start_at),
    UNIQUE (station_id, holder_app_id, idempotency_key)
);

CREATE INDEX gpu_card_holds_open_idx
    ON station.gpu_card_holds (station_id, gpu_uuid, start_at)
    WHERE state IN ('scheduled', 'waiting', 'active', 'ending');

CREATE INDEX gpu_card_holds_holder_idx
    ON station.gpu_card_holds (station_id, holder_app_id, config_key, ended_at DESC);

-- Administrator-set deadline for a running task lease; enforced by deleting the lease's
-- pod so the existing reconcile path reclaims it. Reconcile never reads this column.
ALTER TABLE station.gpu_resource_leases ADD COLUMN admin_deadline_at timestamptz;

ALTER TABLE station.gpu_scheduler_events DROP CONSTRAINT gpu_scheduler_events_entity_type_check;
ALTER TABLE station.gpu_scheduler_events ADD CONSTRAINT gpu_scheduler_events_entity_type_check
    CHECK (entity_type IN ('card', 'lease', 'residency', 'quota', 'reconcile', 'admin', 'hold'));

GRANT SELECT ON station.gpu_card_holds TO vf_t4_auditor;
GRANT SELECT, INSERT, UPDATE ON station.gpu_card_holds TO vf_gpu_runtime;
