-- AppCenter Lifecycle v2: desired_state, operation acceptance/deadline/download_progress
-- timestamps, conservative one-time backfill for active operations, and per-app
-- single-active-operation partial unique index.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM station.app_operations
    WHERE status IN ('accepted', 'running')
    GROUP BY station_id, app_id
    HAVING count(*) > 1
  ) THEN
    RAISE EXCEPTION 'duplicate active app_operations rows exist; resolve before applying migration 0036';
  END IF;
END $$;

ALTER TABLE station.app_installations
  ADD COLUMN desired_state text NOT NULL DEFAULT 'running'
  CHECK (desired_state IN ('running', 'stopped'));

ALTER TABLE station.app_operations
  ADD COLUMN accepted_at timestamptz,
  ADD COLUMN deadline_at timestamptz,
  ADD COLUMN download_progress_at timestamptz;

UPDATE station.app_operations
SET
  accepted_at = COALESCE(accepted_at, updated_at),
  deadline_at = COALESCE(
    deadline_at,
    COALESCE(accepted_at, updated_at) + CASE action
      WHEN 'stop' THEN interval '60 seconds'
      WHEN 'delete' THEN interval '120 seconds'
      WHEN 'start' THEN interval '180 seconds'
      WHEN 'restart' THEN interval '180 seconds'
      ELSE interval '30 minutes'
    END
  ),
  download_progress_at = CASE
    WHEN phase = 'downloading' THEN COALESCE(download_progress_at, updated_at)
    ELSE download_progress_at
  END
WHERE status IN ('accepted', 'running');

ALTER TABLE station.app_operations
  ADD CONSTRAINT app_operations_active_deadlines
  CHECK (
    status NOT IN ('accepted', 'running')
    OR (accepted_at IS NOT NULL AND deadline_at IS NOT NULL AND deadline_at >= accepted_at)
  );

CREATE UNIQUE INDEX app_operations_one_active
  ON station.app_operations (station_id, app_id)
  WHERE status IN ('accepted', 'running');
