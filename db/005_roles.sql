-- Architecture review 2026-11-11 H1: the app no longer owns the tables it must not rewrite.
-- Schema owner = `archlab` (CNPG initdb owner; used ONLY by the migration Job and break-glass).
-- App login  = `archlab_app` (CNPG managed role): SELECT/INSERT on sealed tables, column-scoped UPDATE
-- on mutable state. Only the owner can ALTER TABLE ... DISABLE TRIGGER, so the append-only triggers
-- are now a boundary against the app, not just against accidents.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'archlab_app') THEN
        RAISE EXCEPTION 'role archlab_app missing: add it to the CNPG cluster managed roles before migrating';
    END IF;
END $$;

REVOKE ALL ON SCHEMA studio FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA studio FROM archlab_app;
GRANT USAGE ON SCHEMA studio TO archlab_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA studio TO archlab_app;

-- sealed / evidential: insert + read only
GRANT SELECT, INSERT ON studio.seals, studio.seal_pushes, studio.launch_log, studio.events, studio.artefacts,
    studio.resolutions, studio.calibration, studio.eval_salts, studio.spend, studio.boots, studio.ots_upgrades,
    studio.login_attempts TO archlab_app;
GRANT SELECT ON studio.seed_blocks, studio.schema_migrations, studio.project_members TO archlab_app;
GRANT EXECUTE ON FUNCTION studio.allocate_seeds(text, text, int) TO archlab_app;

-- mutable state, column-scoped where it matters
GRANT SELECT, INSERT ON studio.projects TO archlab_app;
GRANT UPDATE (title, status, stage, verdict, updated_at) ON studio.projects TO archlab_app;
GRANT SELECT, INSERT ON studio.gpu_leases TO archlab_app;
GRANT UPDATE (instance_id, ended_at, end_reason) ON studio.gpu_leases TO archlab_app;
GRANT SELECT, INSERT, UPDATE ON studio.posts TO archlab_app;
GRANT SELECT, INSERT, UPDATE ON studio.users TO archlab_app;
GRANT SELECT, INSERT, DELETE ON studio.sessions TO archlab_app;
GRANT SELECT, INSERT, UPDATE ON studio.alerts TO archlab_app;

-- DBOS keeps its own durable workflow state in schema dbos (created by the app's earlier owner login).
-- The app needs full DML on it; ownership stays with `archlab` (an ALTER OWNER would need role membership
-- the schema owner does not have). DBOS runs no DDL at launch when its schema is current; a DBOS upgrade
-- that migrates its schema must be run once with the owner DSN (RUNBOOK).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'dbos') THEN
        EXECUTE 'GRANT USAGE, CREATE ON SCHEMA dbos TO archlab_app';
        EXECUTE 'GRANT ALL ON ALL TABLES IN SCHEMA dbos TO archlab_app';
        EXECUTE 'GRANT ALL ON ALL SEQUENCES IN SCHEMA dbos TO archlab_app';
        EXECUTE 'GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA dbos TO archlab_app';
        EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE archlab IN SCHEMA dbos GRANT ALL ON TABLES TO archlab_app';
        EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE archlab IN SCHEMA dbos GRANT ALL ON SEQUENCES TO archlab_app';
    END IF;
END $$;
GRANT CREATE ON DATABASE archlab TO archlab_app;  -- DBOS creates schema dbos on a fresh database
