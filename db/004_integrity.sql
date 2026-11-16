-- Architecture review 2026-11-11: C1 (results + verdict committed), H2 (observed image), H4 (calibration
-- record), H6/M6 (resolutions), H7 (lease timeout), H8 (alerts), M5 (hidden eval salt), M8 (seal push
-- record). Applied by the migration Job as the schema owner; the app role only gets the grants in 005.

-- C1: every result is hashed into the hash-chained launch log at the moment the run ends.
-- H2: the image the run actually used (pod imageID / docker RepoDigest) is recorded beside it.
ALTER TABLE studio.launch_log ADD COLUMN IF NOT EXISTS result_sha256 text CHECK (result_sha256 ~ '^[0-9a-f]{64}$');
ALTER TABLE studio.launch_log ADD COLUMN IF NOT EXISTS observed_image text;
DO $$ BEGIN
    ALTER TABLE studio.launch_log ADD CONSTRAINT launch_log_result_hashed
        CHECK (event <> 'outcome' OR outcome NOT IN ('ok', 'failed') OR result_sha256 IS NOT NULL) NOT VALID;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- Row hash v2: concat_ws skips NULLs, so rows without the new columns keep their original hash.
CREATE OR REPLACE FUNCTION studio.launch_log_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    blk int8range; prev text; last_outcome text; last_evidence jsonb; n_prior int;
BEGIN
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
        IF n_prior > 0 THEN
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
    PERFORM pg_advisory_xact_lock(hashtext('studio.launch_log'));
    SELECT row_hash INTO prev FROM studio.launch_log ORDER BY id DESC LIMIT 1;
    NEW.prev_hash := coalesce(prev, repeat('0', 64));
    NEW.at := clock_timestamp();
    NEW.row_hash := encode(sha256(convert_to(
        concat_ws('|', NEW.prev_hash, NEW.project_id, NEW.seal2_commitment, NEW.seed, NEW.attempt, NEW.event,
                  coalesce(NEW.outcome, ''), coalesce(NEW.infra_evidence::text, ''),
                  coalesce(NEW.provider_job_id, ''), to_char(NEW.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                  NEW.result_sha256, NEW.observed_image),
        'UTF8')), 'hex');
    RETURN NEW;
END $$;

-- C1/H6: decision + final commitments use the same seal machinery as seal-1/seal-2.
ALTER TABLE studio.seals DROP CONSTRAINT IF EXISTS seals_stage_check;
ALTER TABLE studio.seals ADD CONSTRAINT seals_stage_check CHECK (stage IN ('seal-1', 'seal-2', 'decision', 'final'));

-- M8: a seal row is written (salt, doc, proofs) BEFORE the ledger push; the push is recorded here.
CREATE TABLE IF NOT EXISTS studio.seal_pushes (
    project_id    text NOT NULL,
    stage         text NOT NULL,
    ledger_commit text NOT NULL,
    at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, stage),
    FOREIGN KEY (project_id, stage) REFERENCES studio.seals(project_id, stage)
);
INSERT INTO studio.seal_pushes(project_id, stage, ledger_commit, at)
    SELECT project_id, stage, ledger_commit, sealed_at FROM studio.seals WHERE ledger_commit IS NOT NULL
    ON CONFLICT DO NOTHING;

-- M6: owner resolution of a CONTESTED verdict (also pushed to the ledger). H1.3: operator annotations.
CREATE TABLE IF NOT EXISTS studio.resolutions (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id    text NOT NULL REFERENCES studio.projects(id),
    kind          text NOT NULL CHECK (kind IN ('resolution', 'annotation', 'retraction', 'reveal')),
    note          text NOT NULL,
    actor         text NOT NULL,
    ledger_commit text,
    at            timestamptz NOT NULL DEFAULT now()
);

-- H4: per-reviewer calibration grade (per-model detection rate = avg(passed) by model).
CREATE TABLE IF NOT EXISTS studio.calibration (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id text NOT NULL REFERENCES studio.projects(id),
    tag        text NOT NULL,
    model      text NOT NULL,
    canary     text NOT NULL,
    passed     boolean NOT NULL,
    reason     text NOT NULL,
    at         timestamptz NOT NULL DEFAULT now()
);

-- M5: the hidden evaluation salt. Generated by the core at SEAL-1, given only to full-scale RUN jobs,
-- revealed at publication. Its hash is in Seal-1.
CREATE TABLE IF NOT EXISTS studio.eval_salts (
    project_id text PRIMARY KEY REFERENCES studio.projects(id),
    salt       bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- H7/M12: each lease knows its own deadline so the sweep can close it without the workflow.
ALTER TABLE studio.gpu_leases ADD COLUMN IF NOT EXISTS timeout_s int;
ALTER TABLE studio.gpu_leases ADD COLUMN IF NOT EXISTS reserved_usd numeric(10,4);

-- H8: alert de-duplication + boot record (restart-loop detection).
CREATE TABLE IF NOT EXISTS studio.alerts (
    key        text PRIMARY KEY,
    last_sent  timestamptz NOT NULL,
    count      int NOT NULL DEFAULT 1,
    last_text  text
);
CREATE TABLE IF NOT EXISTS studio.boots (
    id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at    timestamptz NOT NULL DEFAULT now(),
    image text
);

DROP TRIGGER IF EXISTS seal_pushes_append_only ON studio.seal_pushes;
CREATE TRIGGER seal_pushes_append_only BEFORE UPDATE OR DELETE ON studio.seal_pushes
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS resolutions_append_only ON studio.resolutions;
CREATE TRIGGER resolutions_append_only BEFORE UPDATE OR DELETE ON studio.resolutions
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS calibration_append_only ON studio.calibration;
CREATE TRIGGER calibration_append_only BEFORE UPDATE OR DELETE ON studio.calibration
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS eval_salts_append_only ON studio.eval_salts;
CREATE TRIGGER eval_salts_append_only BEFORE UPDATE OR DELETE ON studio.eval_salts
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
-- seed_blocks / launch_log / seals / events / artefacts: also refuse TRUNCATE.
DROP TRIGGER IF EXISTS seals_no_truncate ON studio.seals;
CREATE TRIGGER seals_no_truncate BEFORE TRUNCATE ON studio.seals FOR EACH STATEMENT EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS events_no_truncate ON studio.events;
CREATE TRIGGER events_no_truncate BEFORE TRUNCATE ON studio.events FOR EACH STATEMENT EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS artefacts_no_truncate ON studio.artefacts;
CREATE TRIGGER artefacts_no_truncate BEFORE TRUNCATE ON studio.artefacts FOR EACH STATEMENT EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS seed_blocks_no_truncate ON studio.seed_blocks;
CREATE TRIGGER seed_blocks_no_truncate BEFORE TRUNCATE ON studio.seed_blocks FOR EACH STATEMENT EXECUTE FUNCTION studio.append_only();
