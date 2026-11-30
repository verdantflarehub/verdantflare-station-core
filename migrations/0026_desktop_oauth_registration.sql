-- DCR is anonymous metadata registration, never a user or connection grant.
CREATE TABLE station.desktop_oauth_clients (
    client_id text PRIMARY KEY CHECK (length(client_id) = 43),
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    client_name text NOT NULL CHECK (length(client_name) <= 128),
    redirect_uri text NOT NULL CHECK (length(redirect_uri) <= 4096),
    registered_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > registered_at)
);
CREATE INDEX desktop_oauth_clients_station_registration
    ON station.desktop_oauth_clients(station_id, registered_at);
CREATE INDEX desktop_oauth_clients_station_expiry
    ON station.desktop_oauth_clients(station_id, expires_at);

-- Shared across replicas. The key is a namespace-separated SHA-256 digest of
-- an already authenticated gateway HMAC key, never the original IP address.
CREATE TABLE station.desktop_oauth_rate_buckets (
    station_id uuid NOT NULL REFERENCES station.configuration(station_id),
    bucket_key bytea NOT NULL CHECK (octet_length(bucket_key) = 32),
    available double precision NOT NULL CHECK (available >= 0 AND available <= 400),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (station_id, bucket_key)
);
