-- Second architecture review 2026-11-11.
-- N-M4: trigger/guard functions run with a pinned search_path, so the app role cannot shadow operators
--       or functions they use; and the app loses CREATE on the database and on schema dbos.
-- N-L2: the launch-log row id is taken AFTER the chain lock, so id order == hash-chain order.

CREATE OR REPLACE FUNCTION studio.launch_log_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, studio AS $$
DECLARE
    blk int8range; prev text; last_outcome text; last_evidence jsonb; n_prior int;
BEGIN
    SELECT seeds INTO blk FROM studio.seed_blocks WHERE project_id = NEW.project_id;
    IF blk IS NULL OR NOT (blk OPERATOR(pg_catalog.@>) NEW.seed) THEN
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
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('studio.launch_log'));
    NEW.id := pg_catalog.nextval('studio.launch_log_id_seq'::regclass);   -- N-L2: id inside the lock
    SELECT row_hash INTO prev FROM studio.launch_log ORDER BY id DESC LIMIT 1;
    NEW.prev_hash := coalesce(prev, pg_catalog.repeat('0', 64));
    NEW.at := pg_catalog.clock_timestamp();
    NEW.row_hash := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        pg_catalog.concat_ws('|', NEW.prev_hash, NEW.project_id, NEW.seal2_commitment, NEW.seed, NEW.attempt, NEW.event,
                  coalesce(NEW.outcome, ''), coalesce(NEW.infra_evidence::text, ''),
                  coalesce(NEW.provider_job_id, ''),
                  pg_catalog.to_char(NEW.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                  NEW.result_sha256, NEW.observed_image),
        'UTF8')), 'hex');
    RETURN NEW;
END $$;

ALTER FUNCTION studio.append_only() SET search_path = pg_catalog, studio;

REVOKE CREATE ON DATABASE archlab FROM archlab_app;
REVOKE CREATE ON SCHEMA dbos FROM archlab_app;
REVOKE CREATE ON SCHEMA public FROM archlab_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
