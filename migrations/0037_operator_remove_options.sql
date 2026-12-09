ALTER TABLE station.app_operations ADD COLUMN purge_data boolean NOT NULL DEFAULT false;
ALTER TABLE station.app_operations ADD CONSTRAINT operator_purge_only_delete CHECK (NOT purge_data OR action = 'delete');
