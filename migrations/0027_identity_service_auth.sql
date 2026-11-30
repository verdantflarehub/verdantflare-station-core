-- This receiver registry stores digests only, never a callable credential.
CREATE TABLE station.identity_service_keys (
    key_id text PRIMARY KEY CHECK (key_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$'),
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    caller_service text NOT NULL CHECK (caller_service IN ('core','studio')),
    target_service text NOT NULL CHECK (target_service IN ('core','studio') AND target_service <> caller_service),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    not_before timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (expires_at > not_before AND expires_at <= not_before + interval '30 days')
);
CREATE INDEX identity_service_keys_direction
    ON station.identity_service_keys(station_id,caller_service,target_service);
CREATE TABLE station.identity_service_routes (
    key_id text NOT NULL REFERENCES station.identity_service_keys(key_id),
    method text NOT NULL CHECK (method = 'POST'),
    route text NOT NULL CHECK (length(route) BETWEEN 1 AND 256),
    PRIMARY KEY (key_id,method,route)
);
CREATE TABLE station.identity_service_rate_buckets (
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    bucket_key bytea NOT NULL CHECK (octet_length(bucket_key) = 32),
    available double precision NOT NULL CHECK (available >= 0 AND available <= 400),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (station_id,bucket_key)
);
