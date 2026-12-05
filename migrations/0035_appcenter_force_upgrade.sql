-- An admin force upgrade binds exactly one failed INSTALLATION_BUSY upgrade.
-- Historical operations stay NULL; a basis can be used by at most one force.
ALTER TABLE station.app_operations
  ADD COLUMN force_basis_operation_id uuid REFERENCES station.app_operations(operation_id);
ALTER TABLE station.app_operations
  ADD CONSTRAINT app_operations_force_basis_upgrade
  CHECK (force_basis_operation_id IS NULL OR (action = 'upgrade' AND force_basis_operation_id <> operation_id));
CREATE UNIQUE INDEX app_operations_force_basis ON station.app_operations(force_basis_operation_id)
  WHERE force_basis_operation_id IS NOT NULL;
-- Optional structured audit context. Existing events and writers stay NULL.
ALTER TABLE station.audit_events
  ADD COLUMN details jsonb;
ALTER TABLE station.audit_events
  ADD CONSTRAINT audit_events_details_object
  CHECK (details IS NULL OR (jsonb_typeof(details) = 'object' AND octet_length(details::text) <= 4096));
