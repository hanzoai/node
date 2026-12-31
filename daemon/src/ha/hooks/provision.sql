\set ON_ERROR_STOP on
-- What the hanzod hook needs from Postgres, and no more. Run once on the writer, as a superuser, in one
-- transaction (the schema, its functions and the role replicate; a member restored from a base backup of the
-- writer carries them):
--
--   psql -X -1 -v hook_role=<the role HANZO_HA_PG_CONNINFO_FILE names> -f provision.sql
--
-- A failed statement stops the run (this file sets ON_ERROR_STOP itself) and, under -1, rolls all of it back. -X keeps
-- a psqlrc from changing the session; AUTOCOMMIT must be on, which the file checks.
--
-- The role is created here when it does not exist, with no superuser, replication, database-creating or
-- role-creating right. A role that exists is stripped to the same: the run is refused when it owns any object in any
-- database, holds a grant in a database other than this one, is a superuser, or is a member of any role but
-- pg_read_all_settings; otherwise every grant it holds here and on shared objects (parameters included), its default
-- privileges, its per-role settings and its members are removed before the grants below are made. The hook connects
-- as a role of its own, and refuses to promote, follow or create a slot as a superuser. This file sets no credential;
-- the role signs in with the one the conninfo carries, and pg_hba.conf admits it as it admits any role.
--
-- What the role holds is what the hook runs and nothing beside it:
--   ALTER SYSTEM on three parameters   fencing writes, opening a standby, pointing it at a new writer
--   EXECUTE on pg_promote, pg_reload_conf, pg_ls_waldir
--   pg_read_all_settings               primary_conninfo may not be read without it
--   EXECUTE on four functions below, each of which acts as the superuser that runs this file
-- It holds no superuser and no REPLICATION (a base backup is every file of the cluster), no pg_signal_backend
-- (it would end any non-superuser's backend, a walsender's too), no pg_monitor (it reads every session's query) and
-- no EXECUTE on pg_read_file, which reads global/1260 (every role's SCRAM verifier) and server.key.
--
-- ALTER SYSTEM on primary_conninfo takes any value: Postgres cannot limit a parameter grant to a value. A role that
-- points it at another host sends that host the walreceiver's credential, so the replication role signs in with a
-- certificate, or with a password under `require_auth=scram-sha-256` (libpq 16) in the hook's conninfo template.

-- Run with psql, and with AUTOCOMMIT on: with it off the first statement opens a transaction that psql never commits.
\if :AUTOCOMMIT
\else
DO $$ BEGIN RAISE EXCEPTION 'run this file with psql -X -1: AUTOCOMMIT is off'; END $$;
\endif

-- The run is one transaction or it does nothing: what the checks below read cannot change between them and what
-- follows them.
SELECT pg_catalog.now()::text AS began \gset
SELECT pg_catalog.pg_sleep(0.01);
SELECT pg_catalog.now()::text = :'began' AS one_transaction \gset
\if :one_transaction
\else
DO $$ BEGIN RAISE EXCEPTION 'run this file with psql -1, so that it is one transaction or nothing'; END $$;
\endif

-- Nothing is created by a role that is no superuser: the first failure is this one.
DO $$
BEGIN
  IF NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER) THEN
    RAISE EXCEPTION 'run as a superuser: the functions below act as their owner';
  END IF;
END
$$;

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
  -- A role that owns an object is refused, not stripped: its objects would be reassigned to a superuser (a
  -- SECURITY DEFINER function it wrote would then run as one) or dropped (data lost), and neither is this file's to
  -- decide. pg_shdepend holds every database's rows, so an object in another database is seen here.
  IF EXISTS (SELECT FROM pg_catalog.pg_shdepend d JOIN pg_catalog.pg_roles r ON r.oid = d.refobjid
             WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND d.deptype = 'o' AND r.rolname = hook) THEN
    RAISE EXCEPTION 'the role % owns objects: reassign or drop them first, this file strips grants and removes no object', hook;
  END IF;
  -- DROP OWNED below revokes the role's grants in this database and on shared objects; a grant in another database
  -- it cannot reach.
  IF EXISTS (SELECT FROM pg_catalog.pg_shdepend d JOIN pg_catalog.pg_roles r ON r.oid = d.refobjid
             WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND r.rolname = hook
             AND d.dbid NOT IN (0, (SELECT db.oid FROM pg_catalog.pg_database db WHERE db.datname = pg_catalog.current_database()))) THEN
    RAISE EXCEPTION 'the role % holds grants in another database: run this file there, or revoke them first', hook;
  END IF;
END
$$;

-- A role that existed keeps nothing it was given beyond these attributes and the grants below: not a grant on an
-- object, a shared object or a parameter (ALTER SYSTEM on archive_command is a command run as the server's user),
-- not a default privilege, not a per-role setting, and no role that is a member of it.
ALTER ROLE :"hook_role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT;
DROP OWNED BY :"hook_role";
ALTER ROLE :"hook_role" RESET ALL;
DO $$
DECLARE
  hook text := pg_catalog.current_setting('hanzo_ha.hook_role');
  held record;
BEGIN
  FOR held IN SELECT m.rolname AS member
              FROM pg_catalog.pg_auth_members am
              JOIN pg_catalog.pg_roles m ON m.oid = am.member
              JOIN pg_catalog.pg_roles g ON g.oid = am.roleid
              WHERE g.rolname = hook LOOP
    EXECUTE pg_catalog.format('REVOKE %I FROM %I', hook, held.member);
  END LOOP;
  FOR held IN SELECT db.datname AS datname
              FROM pg_catalog.pg_db_role_setting s
              JOIN pg_catalog.pg_roles r ON r.oid = s.setrole
              JOIN pg_catalog.pg_database db ON db.oid = s.setdatabase
              WHERE r.rolname = hook LOOP
    EXECUTE pg_catalog.format('ALTER ROLE %I IN DATABASE %I RESET ALL', hook, held.datname);
  END LOOP;
  -- What was not removed is not left to a later reader to find: the run stops, and under -1 undoes itself.
  IF EXISTS (SELECT FROM pg_catalog.pg_auth_members am JOIN pg_catalog.pg_roles g ON g.oid = am.roleid WHERE g.rolname = hook) THEN
    RAISE EXCEPTION 'the role % still has members after REVOKE: revoke them by hand, naming their grantor', hook;
  END IF;
  IF EXISTS (SELECT FROM pg_catalog.pg_shdepend d JOIN pg_catalog.pg_roles r ON r.oid = d.refobjid
             WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND r.rolname = hook) THEN
    RAISE EXCEPTION 'the role % still holds something after DROP OWNED', hook;
  END IF;
END
$$;
REVOKE ALL ON FUNCTION pg_catalog.pg_read_file(text), pg_catalog.pg_read_file(text, bigint, bigint), pg_catalog.pg_read_file(text, bigint, bigint, boolean) FROM :"hook_role";

REVOKE ALL ON SCHEMA hanzo_ha FROM PUBLIC;

-- The timeline the volume's base backup or pg_rewind began on: START TIMELINE (pg_basebackup) or
-- BACKUP METHOD: pg_rewind + START WAL LOCATION file timeline + optional START TIME epoch of
-- backup_label.old in the data directory, and nothing else of it, nor of any other file.
CREATE OR REPLACE FUNCTION hanzo_ha.backup_label_timeline() RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  txt text := pg_catalog.pg_read_file('backup_label.old', 0, 4096, true);
  base_tli text;
  rewind_hex text;
  started_raw text;
  started_epoch text;
BEGIN
  IF txt IS NULL THEN
    RETURN '';
  END IF;
  base_tli := substring(txt FROM 'START TIMELINE: ([0-9]+)');
  IF base_tli IS NOT NULL THEN
    RETURN base_tli;
  END IF;
  IF substring(txt FROM 'BACKUP METHOD:[[:space:]]*pg_rewind') IS NOT NULL THEN
    rewind_hex := substring(txt FROM 'START WAL LOCATION:[^()]*\(file ([0-9A-Fa-f]{8})');
    IF rewind_hex IS NOT NULL THEN
      started_raw := substring(txt FROM 'START TIME:[[:space:]]*([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?: [^\r\n]+)?)');
      IF started_raw IS NOT NULL THEN
        BEGIN
          started_epoch := floor(extract(epoch FROM started_raw::timestamptz))::bigint::text;
        EXCEPTION WHEN OTHERS THEN
          started_epoch := NULL;
        END;
      END IF;
      RETURN 'rewind:0x' || lower(rewind_hex) || coalesce(':' || started_epoch, '');
    END IF;
  END IF;
  RETURN '';
END
$$;

-- Drops the writers already connected: the client sessions of roles that are not superusers, the hook's own
-- role's excepted; the caller gets the count. A superuser's session is left alone (the operator's own). This is the
-- end of sessions that were open when the fence went up, not a barrier: default_transaction_read_only and
-- synchronous_commit are settings any session may change, so a client that connects afterwards and sets them writes
-- unless pg_hba.conf refuses it.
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

-- A subscriber can receive WAL before it commits. Report the slowest
-- durable origin and the largest observed gap. A disconnected database,
-- parallel worker or missing origin cannot supply evidence for promotion.
-- Return no subscription names, connection strings or per-tenant data.
CREATE OR REPLACE FUNCTION hanzo_ha.logical_progress() RETURNS TABLE (active bigint, applied numeric, backlog numeric)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  WITH progress AS (
    SELECT d.oid AS db, s.subenabled, a.pid, o.remote_lsn,
           greatest(a.received_lsn, a.latest_end_lsn) AS received,
           s.subenabled AND s.subslotname IS NOT NULL AND s.subskiplsn = '0/0'::pg_lsn
             AND a.pid IS NOT NULL AND a.received_lsn IS NOT NULL
             AND NOT EXISTS (SELECT FROM pg_catalog.pg_stat_subscription w
                             WHERE w.subid = s.oid AND w.relid IS NOT NULL)
             AND a.last_msg_receipt_time BETWEEN statement_timestamp() - interval '30 seconds'
                                             AND statement_timestamp() + interval '2 seconds'
             AND o.remote_lsn > '0/0'::pg_lsn
             AND o.local_lsn <= pg_current_wal_flush_lsn() AS valid
    FROM pg_catalog.pg_database d
    LEFT JOIN pg_catalog.pg_subscription s ON s.subdbid = d.oid
    LEFT JOIN pg_catalog.pg_stat_subscription a ON a.subid = s.oid AND a.worker_type = 'apply'
    LEFT JOIN pg_catalog.pg_replication_origin_status o ON o.external_id = 'pg_' || s.oid::text
    WHERE d.datallowconn AND NOT d.datistemplate
  )
  SELECT count(*) FILTER (WHERE subenabled OR pid IS NOT NULL),
         CASE WHEN bool_and(valid IS TRUE) AND count(*) = count(DISTINCT db)
              THEN min(remote_lsn) - '0/0'::pg_lsn END,
         CASE WHEN bool_and(valid IS TRUE) AND count(*) = count(DISTINCT db)
              THEN max(greatest(received - remote_lsn, 0)) END
  FROM progress
$$;

ALTER FUNCTION hanzo_ha.logical_progress() OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION hanzo_ha.logical_progress() FROM PUBLIC;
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
GRANT EXECUTE ON FUNCTION hanzo_ha.backup_label_timeline(), hanzo_ha.drop_writers(), hanzo_ha.ensure_slot(text), hanzo_ha.logical_progress() TO :"hook_role";
