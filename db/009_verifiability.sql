-- Verifiability phase C (2026-11-16). Additive and idempotent; no existing row or check is loosened for
-- existing stages, and the launch-log rules (001) are untouched.
-- DEPLOY ORDER: run this migration (migration Job) BEFORE the archlab-wf-8 core starts. The core already
-- refuses to serve with pending migrations (studio.main serve); without 009 a v2 project would fail at
-- the beacon stage (seals_stage_check).
-- The operator Rekor key is NOT in the DB: it is a k8s Secret file (ARCHLAB_OPERATOR_KEY_FILE).
--  * seals.stage gains 'beacon' (schema v2: the drand round chosen by rule after Seal-2 and the eval salt
--    derived from it) and 'replication' (reserved for phase D; nothing writes it yet).
--  * replica_log: append-only ledger for future independent replications (phase D: replicators commit to
--    their result hash before results are revealed). Created now so the shape is fixed; no code writes it yet.

ALTER TABLE studio.seals DROP CONSTRAINT IF EXISTS seals_stage_check;
ALTER TABLE studio.seals ADD CONSTRAINT seals_stage_check
    CHECK (stage IN ('seal-1', 'seal-2', 'beacon', 'decision', 'final', 'replication'));

CREATE TABLE IF NOT EXISTS studio.replica_log (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id       text        NOT NULL REFERENCES studio.projects(id),
    replicator       text        NOT NULL CHECK (length(replicator) BETWEEN 1 AND 200),
    seal2_commitment text        NOT NULL CHECK (seal2_commitment ~ '^[0-9a-f]{64}$'),
    seed             bigint      NOT NULL,
    event            text        NOT NULL CHECK (event IN ('commit', 'reveal')),
    metrics_sha256   text        CHECK (metrics_sha256 ~ '^[0-9a-f]{64}$'),
    result_sha256    text        CHECK (result_sha256 ~ '^[0-9a-f]{64}$'),
    record           jsonb       NOT NULL DEFAULT '{}'::jsonb,
    at               timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (event <> 'commit' OR metrics_sha256 IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS replica_log_once
    ON studio.replica_log (project_id, replicator, seed, event);

DROP TRIGGER IF EXISTS replica_log_no_update ON studio.replica_log;
CREATE TRIGGER replica_log_no_update BEFORE UPDATE OR DELETE ON studio.replica_log
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS replica_log_no_truncate ON studio.replica_log;
CREATE TRIGGER replica_log_no_truncate BEFORE TRUNCATE ON studio.replica_log
    FOR EACH STATEMENT EXECUTE FUNCTION studio.append_only();

-- Fourth review #6: the operator statement chain. One row per Seal-1/Seal-2 statement the core will log under
-- the operator key; seq is the primary key (0, 1, 2, ...), so two projects can never take the same link,
-- and prev of each statement is the sha256 of the statement at seq - 1.
CREATE TABLE IF NOT EXISTS studio.operator_chain (
    seq         bigint PRIMARY KEY CHECK (seq >= 0),
    stmt_sha256 text NOT NULL UNIQUE CHECK (stmt_sha256 ~ '^[0-9a-f]{64}$'),
    statement   text NOT NULL,
    project_id  text NOT NULL REFERENCES studio.projects(id),
    stage       text NOT NULL CHECK (stage IN ('seal-1', 'seal-2')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, stage)
);
DROP TRIGGER IF EXISTS operator_chain_no_update ON studio.operator_chain;
CREATE TRIGGER operator_chain_no_update BEFORE UPDATE OR DELETE ON studio.operator_chain
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS operator_chain_no_truncate ON studio.operator_chain;
CREATE TRIGGER operator_chain_no_truncate BEFORE TRUNCATE ON studio.operator_chain
    FOR EACH STATEMENT EXECUTE FUNCTION studio.append_only();

-- Same boundary as the other ledgers (005): the app may read and append, never rewrite.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'archlab_app') THEN
        GRANT SELECT, INSERT ON studio.replica_log, studio.operator_chain TO archlab_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON studio.replica_log, studio.operator_chain FROM archlab_app;
        GRANT USAGE ON ALL SEQUENCES IN SCHEMA studio TO archlab_app;
    END IF;
END $$;
