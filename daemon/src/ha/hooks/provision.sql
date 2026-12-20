-- What the hanzod hook needs from Postgres, and no more. Run once on the writer, as a superuser, in one
-- transaction (the schema, its functions and the role replicate; a member restored from a base backup of the
-- writer carries them):
--
--   psql -1 -v ON_ERROR_STOP=1 -v hook_role=<the role HANZO_HA_PG_CONNINFO_FILE names> -f provision.sql
--
-- The role is created here when it does not exist, with no superuser, replication, database-creating or
-- role-creating right. It is refused when it is a superuser or a member of any role: the hook connects as a role
-- of its own, and the hook refuses to run as a superuser. This file sets no credential; the role signs in with the
-- one the conninfo carries, and pg_hba.conf admits it as it admits any role.
--
-- What the role holds is what the hook runs and nothing beside it:
--   ALTER SYSTEM on three parameters   fencing writes, opening a standby, pointing it at a new writer
--   EXECUTE on pg_promote, pg_reload_conf, pg_ls_waldir
--   pg_read_all_settings               primary_conninfo may not be read without it
--   EXECUTE on three functions below, each of which acts as the superuser that runs this file
-- It holds no superuser and no REPLICATION (a base backup is every file of the cluster), no pg_signal_backend
-- (it would end any non-superuser's backend, a walsender's too), no pg_monitor (it reads every session's query) and
-- no EXECUTE on pg_read_file, which reads global/1260 (every role's SCRAM verifier) and server.key.

-- The run is one transaction or it does nothing: what the checks below read cannot change between them and what
-- follows them.
SELECT pg_catalog.now()::text AS began \gset
SELECT pg_catalog.pg_sleep(0.01);
SELECT pg_catalog.now()::text = :'began' AS one_transaction \gset
\if :one_transaction
\else
DO $$ BEGIN RAISE EXCEPTION 'run this file with psql -1, so that it is one transaction or nothing'; END $$;
\endif

-- A schema is created by this run or already owned by the superuser that runs it; there is no step between looking and creating.
SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_namespace WHERE nspname = 'hanzo_ha') AS new_schema \gset
\if :new_schema
CREATE SCHEMA hanzo_ha AUTHORIZATION CURRENT_USER;
\endif
SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = :'hook_role') AS new_role \gset
\if :new_role
CREATE ROLE :"hook_role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 8;
\endif

SELECT pg_catalog.set_config('hanzo_ha.hook_role', :'hook_role', true);
DO $$
DECLARE
  hook text := pg_catalog.current_setting('hanzo_ha.hook_role');
BEGIN
  IF NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER) THEN
    RAISE EXCEPTION 'run as a superuser: the functions below act as their owner';
  END IF;
  IF pg_catalog.current_setting('server_version_num')::integer < 150000 THEN
    RAISE EXCEPTION 'GRANT ALTER SYSTEM ON PARAMETER needs Postgres 15 or later';
  END IF;
  IF hook = CURRENT_USER OR EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = hook AND rolsuper) THEN
    RAISE EXCEPTION 'the role % is a superuser: the hook connects as a role of its own, which this file creates', hook;
  END IF;
  IF EXISTS (SELECT FROM pg_catalog.pg_auth_members m
             JOIN pg_catalog.pg_roles r ON r.oid = m.member
             JOIN pg_catalog.pg_roles g ON g.oid = m.roleid
             WHERE r.rolname = hook AND g.rolname <> 'pg_read_all_settings') THEN
    RAISE EXCEPTION 'the role % is a member of another role: it holds what this file grants and nothing else', hook;
  END IF;
  IF EXISTS (SELECT FROM pg_catalog.pg_namespace n WHERE n.nspname = 'hanzo_ha'
             AND n.nspowner <> (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER)) THEN
    RAISE EXCEPTION 'the schema hanzo_ha exists and another role owns it';
  END IF;
END
$$;

-- A role that existed keeps nothing it was given beyond these attributes and the grants below.
ALTER ROLE :"hook_role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
REVOKE ALL ON FUNCTION pg_catalog.pg_read_file(text), pg_catalog.pg_read_file(text, bigint, bigint), pg_catalog.pg_read_file(text, bigint, bigint, boolean) FROM :"hook_role";

REVOKE ALL ON SCHEMA hanzo_ha FROM PUBLIC;

-- The timeline the volume's base backup began on: the START TIMELINE of backup_label.old in the data directory, and
-- nothing else of it, nor of any other file.
CREATE OR REPLACE FUNCTION hanzo_ha.backup_label_timeline() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT coalesce(substring(pg_catalog.pg_read_file('backup_label.old', 0, 4096, true) FROM 'START TIMELINE: ([0-9]+)'), '')
$$;

-- Drops the writers already connected: the client sessions of roles that are not superusers, the hook's own
-- role's excepted. A superuser's session is left alone and ends nothing for the hook; the caller gets the count.
CREATE OR REPLACE FUNCTION hanzo_ha.drop_writers() RETURNS integer
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT count(pg_catalog.pg_terminate_backend(a.pid))::integer
  FROM pg_catalog.pg_stat_activity a
  JOIN pg_catalog.pg_roles r ON r.oid = a.usesysid
  WHERE a.backend_type = 'client backend'
    AND a.pid <> pg_catalog.pg_backend_pid()
    AND NOT r.rolsuper
    AND r.rolname <> session_user
$$;

-- A physical replication slot of that name, when there is none: creating one is a right of REPLICATION, which the
-- hook's role does not hold.
CREATE OR REPLACE FUNCTION hanzo_ha.ensure_slot(slot text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF slot IS NULL OR slot !~ '^[a-z0-9_]{1,63}$' THEN
    RAISE EXCEPTION 'not a slot name: %', slot;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_replication_slots WHERE slot_name = slot) THEN
    PERFORM pg_catalog.pg_create_physical_replication_slot(slot);
  END IF;
END
$$;

ALTER FUNCTION hanzo_ha.backup_label_timeline() OWNER TO CURRENT_USER;
ALTER FUNCTION hanzo_ha.drop_writers() OWNER TO CURRENT_USER;
ALTER FUNCTION hanzo_ha.ensure_slot(text) OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION hanzo_ha.backup_label_timeline() FROM PUBLIC;
REVOKE ALL ON FUNCTION hanzo_ha.drop_writers() FROM PUBLIC;
REVOKE ALL ON FUNCTION hanzo_ha.ensure_slot(text) FROM PUBLIC;

GRANT ALTER SYSTEM ON PARAMETER default_transaction_read_only, synchronous_standby_names, primary_conninfo TO :"hook_role";
GRANT EXECUTE ON FUNCTION pg_catalog.pg_promote(boolean, integer), pg_catalog.pg_reload_conf(), pg_catalog.pg_ls_waldir() TO :"hook_role";
GRANT pg_read_all_settings TO :"hook_role";
GRANT USAGE ON SCHEMA hanzo_ha TO :"hook_role";
GRANT EXECUTE ON FUNCTION hanzo_ha.backup_label_timeline(), hanzo_ha.drop_writers(), hanzo_ha.ensure_slot(text) TO :"hook_role";
