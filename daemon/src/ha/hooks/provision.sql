-- The Postgres side of the hanzod hook's re-seed proof. Run once by a superuser on the writer
-- (the function replicates, and a member restored from a base backup of the writer carries it):
--
--   psql -v ON_ERROR_STOP=1 -v hook_role=<the role HANZO_HA_PG_CONNINFO_FILE names> -f provision.sql
--
-- The hook reads a member as re-seeded from the START TIMELINE of backup_label.old in the data
-- directory. pg_read_file reads any file there (global/1260 holds every role's SCRAM verifier,
-- server.key the TLS key), so the hook's role holds no EXECUTE on it. It holds this one function,
-- owned by the superuser that runs this file, which reads that one file and returns the one number.

DO $$
BEGIN
  IF NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER) THEN
    RAISE EXCEPTION 'run as a superuser: the function reads the data directory as its owner';
  END IF;
  IF EXISTS (SELECT FROM pg_catalog.pg_namespace n WHERE n.nspname = 'hanzo_ha'
             AND n.nspowner <> (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER)) THEN
    RAISE EXCEPTION 'the schema hanzo_ha exists and another role owns it';
  END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS hanzo_ha;
REVOKE ALL ON SCHEMA hanzo_ha FROM PUBLIC;

CREATE OR REPLACE FUNCTION hanzo_ha.backup_label_timeline() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT coalesce(substring(pg_catalog.pg_read_file('backup_label.old', 0, 4096, true) FROM 'START TIMELINE: ([0-9]+)'), '')
$$;

ALTER FUNCTION hanzo_ha.backup_label_timeline() OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION hanzo_ha.backup_label_timeline() FROM PUBLIC;
GRANT USAGE ON SCHEMA hanzo_ha TO :"hook_role";
GRANT EXECUTE ON FUNCTION hanzo_ha.backup_label_timeline() TO :"hook_role";
