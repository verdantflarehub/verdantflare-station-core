-- A private accepted-operation binding. It is not an installable catalog entry.
-- Nullable for exact terminal replay and in-flight legacy compatibility.
ALTER TABLE station.runtime_app_executions
  ADD COLUMN target_binding jsonb;
ALTER TABLE station.runtime_app_executions
  ADD CONSTRAINT runtime_app_target_binding_object
  CHECK (target_binding IS NULL OR jsonb_typeof(target_binding) = 'object');
