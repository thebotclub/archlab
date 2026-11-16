-- ArchLab Studio: seed registry + append-only launch log (review H4).
-- Postgres 17. Idempotent where practical. Schema: studio.

CREATE SCHEMA IF NOT EXISTS studio;

-- Seed registry: the studio allocates seed blocks; blocks can never overlap across projects
-- (the predecessor reused seeds across two campaigns).
CREATE TABLE IF NOT EXISTS studio.seed_blocks (
    project_id   text        NOT NULL,
    family_id    text        NOT NULL,
    seeds        int8range   NOT NULL CHECK (NOT isempty(seeds) AND lower(seeds) >= 0),
    allocated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id),
    EXCLUDE USING gist (seeds WITH &&)
);

CREATE OR REPLACE FUNCTION studio.allocate_seeds(p_project text, p_family text, p_n int)
RETURNS int8range LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, studio AS $$
DECLARE r int8range; nxt bigint;
BEGIN
    IF p_n <= 0 OR p_n > 100000 THEN RAISE EXCEPTION 'seed block size % out of range', p_n; END IF;
    LOCK TABLE studio.seed_blocks IN EXCLUSIVE MODE;
    SELECT coalesce(max(upper(seeds)), 1000000) INTO nxt FROM studio.seed_blocks;
    r := int8range(nxt, nxt + p_n);
    INSERT INTO studio.seed_blocks(project_id, family_id, seeds) VALUES (p_project, p_family, r);
    RETURN r;
END $$;

-- Launch log: every job launch and every outcome is a row. No UPDATE, no DELETE, no TRUNCATE.
-- Rows are hash-chained so a dump can be checked offline and mirrored into the ledger.
CREATE TABLE IF NOT EXISTS studio.launch_log (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id       text        NOT NULL,
    seal2_commitment text        NOT NULL CHECK (seal2_commitment ~ '^[0-9a-f]{64}$'),
    seed             bigint      NOT NULL,
    attempt          int         NOT NULL CHECK (attempt >= 1),
    event            text        NOT NULL CHECK (event IN ('launch', 'outcome')),
    outcome          text        CHECK (outcome IN ('ok', 'failed', 'preempted', 'oom', 'node_lost', 'provider_error')),
    infra_evidence   jsonb,
    provider_job_id  text,
    at               timestamptz NOT NULL DEFAULT clock_timestamp(),
    prev_hash        text        NOT NULL,
    row_hash         text        NOT NULL,
    CHECK ((event = 'launch' AND outcome IS NULL) OR (event = 'outcome' AND outcome IS NOT NULL)),
    CHECK (outcome NOT IN ('preempted', 'oom', 'node_lost', 'provider_error') OR infra_evidence IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS launch_log_one_launch ON studio.launch_log (project_id, seed, attempt) WHERE event = 'launch';
CREATE UNIQUE INDEX IF NOT EXISTS launch_log_one_outcome ON studio.launch_log (project_id, seed, attempt) WHERE event = 'outcome';

CREATE OR REPLACE FUNCTION studio.launch_log_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    blk int8range; prev text; last_outcome text; last_evidence jsonb; n_prior int;
BEGIN
    -- 1. seed must be in the project's allocated block
    SELECT seeds INTO blk FROM studio.seed_blocks WHERE project_id = NEW.project_id;
    IF blk IS NULL OR NOT (blk @> NEW.seed) THEN
        RAISE EXCEPTION 'seed % not in the block allocated to %', NEW.seed, NEW.project_id;
    END IF;
    IF NEW.event = 'launch' THEN
        SELECT count(*) INTO n_prior FROM studio.launch_log
         WHERE project_id = NEW.project_id AND seed = NEW.seed AND event = 'launch';
        IF NEW.attempt <> n_prior + 1 THEN
            RAISE EXCEPTION 'attempt must be % for seed %', n_prior + 1, NEW.seed;
        END IF;
        IF n_prior > 0 THEN  -- 2. re-run only after an infra failure with evidence
            SELECT outcome, infra_evidence INTO last_outcome, last_evidence FROM studio.launch_log
             WHERE project_id = NEW.project_id AND seed = NEW.seed AND attempt = n_prior AND event = 'outcome';
            IF last_outcome IS NULL THEN
                RAISE EXCEPTION 'seed % attempt % has no outcome yet', NEW.seed, n_prior;
            END IF;
            IF last_outcome IN ('ok', 'failed') THEN
                RAISE EXCEPTION 'seed % already produced a result (%); no rerun-until-pass', NEW.seed, last_outcome;
            END IF;
        END IF;
    ELSE
        PERFORM 1 FROM studio.launch_log WHERE project_id = NEW.project_id AND seed = NEW.seed
            AND attempt = NEW.attempt AND event = 'launch';
        IF NOT FOUND THEN RAISE EXCEPTION 'outcome for a launch that was never logged'; END IF;
    END IF;
    -- 3. hash chain (serialised so two inserts can't share a prev_hash)
    PERFORM pg_advisory_xact_lock(hashtext('studio.launch_log'));
    SELECT row_hash INTO prev FROM studio.launch_log ORDER BY id DESC LIMIT 1;
    NEW.prev_hash := coalesce(prev, repeat('0', 64));
    NEW.at := clock_timestamp();
    NEW.row_hash := encode(sha256(convert_to(
        concat_ws('|', NEW.prev_hash, NEW.project_id, NEW.seal2_commitment, NEW.seed, NEW.attempt, NEW.event,
                  coalesce(NEW.outcome, ''), coalesce(NEW.infra_evidence::text, ''),
                  coalesce(NEW.provider_job_id, ''), to_char(NEW.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')),
        'UTF8')), 'hex');
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION studio.append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only (% refused)', TG_TABLE_NAME, TG_OP;
END $$;

DROP TRIGGER IF EXISTS launch_log_guard ON studio.launch_log;
CREATE TRIGGER launch_log_guard BEFORE INSERT ON studio.launch_log
    FOR EACH ROW EXECUTE FUNCTION studio.launch_log_guard();
DROP TRIGGER IF EXISTS launch_log_no_update ON studio.launch_log;
CREATE TRIGGER launch_log_no_update BEFORE UPDATE OR DELETE ON studio.launch_log
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS launch_log_no_truncate ON studio.launch_log;
CREATE TRIGGER launch_log_no_truncate BEFORE TRUNCATE ON studio.launch_log
    FOR EACH STATEMENT EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS seed_blocks_no_update ON studio.seed_blocks;
CREATE TRIGGER seed_blocks_no_update BEFORE UPDATE OR DELETE ON studio.seed_blocks
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();

-- The app role may only INSERT/SELECT; triggers are owned by the schema owner (not the app role),
-- so the app cannot disable them. Role created by the deploy, granted here if it exists.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'archlab_app') THEN
        GRANT USAGE ON SCHEMA studio TO archlab_app;
        GRANT SELECT, INSERT ON studio.launch_log TO archlab_app;
        GRANT SELECT ON studio.seed_blocks TO archlab_app;
        GRANT EXECUTE ON FUNCTION studio.allocate_seeds(text, text, int) TO archlab_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON studio.launch_log, studio.seed_blocks FROM archlab_app;
    END IF;
END $$;
