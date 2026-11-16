-- Positive controls for 001_sealing.sql. Run in a scratch database after applying 001.
-- Every forbidden action must raise; the script stops (ON_ERROR_STOP) if any expectation fails.
\set ON_ERROR_STOP on
CREATE OR REPLACE FUNCTION pg_temp.must_fail(sql text, label text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    BEGIN
        EXECUTE sql;
    EXCEPTION WHEN OTHERS THEN
        RAISE NOTICE 'REFUSED as expected: % (%)', label, SQLERRM;
        RETURN;
    END;
    RAISE EXCEPTION 'CONTROL FAILED: % was allowed', label;
END $$;

SELECT studio.allocate_seeds('p-a', 'f-1', 10) AS block_a;
SELECT studio.allocate_seeds('p-b', 'f-1', 5)  AS block_b;
SELECT pg_temp.must_fail($q$INSERT INTO studio.seed_blocks(project_id,family_id,seeds) VALUES ('p-c','f-2',int8range(1000005,1000020))$q$, 'overlapping seed block');
SELECT pg_temp.must_fail($q$UPDATE studio.seed_blocks SET seeds=int8range(0,5) WHERE project_id='p-a'$q$, 'update seed block');

\set c '''aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'''
INSERT INTO studio.launch_log(project_id,seal2_commitment,seed,attempt,event,prev_hash,row_hash) VALUES ('p-a',:c,1000000,1,'launch','','');
SELECT pg_temp.must_fail(format($q$INSERT INTO studio.launch_log(project_id,seal2_commitment,seed,attempt,event,prev_hash,row_hash) VALUES ('p-a',%L,1000010,1,'launch','','')$q$, :c), 'seed outside own block (belongs to p-b)');
SELECT pg_temp.must_fail(format($q$INSERT INTO studio.launch_log(project_id,seal2_commitment,seed,attempt,event,prev_hash,row_hash) VALUES ('p-a',%L,1000000,2,'launch','','')$q$, :c), 'second attempt while first has no outcome');
SELECT pg_temp.must_fail(format($q$INSERT INTO studio.launch_log(project_id,seal2_commitment,seed,attempt,event,outcome,prev_hash,row_hash) VALUES ('p-a',%L,1000000,1,'outcome','preempted','','')$q$, :c), 'preempted without evidence');
INSERT INTO studio.launch_log(project_id,seal2_commitment,seed,attempt,event,outcome,infra_evidence,prev_hash,row_hash) VALUES ('p-a',:c,1000000,1,'outcome','preempted','{"notice":"spot reclaim"}','','');
INSERT INTO studio.launch_log(project_id,seal2_commitment,seed,attempt,event,prev_hash,row_hash) VALUES ('p-a',:c,1000000,2,'launch','','');
INSERT INTO studio.launch_log(project_id,seal2_commitment,seed,attempt,event,outcome,prev_hash,row_hash) VALUES ('p-a',:c,1000000,2,'outcome','ok','','');
SELECT pg_temp.must_fail(format($q$INSERT INTO studio.launch_log(project_id,seal2_commitment,seed,attempt,event,prev_hash,row_hash) VALUES ('p-a',%L,1000000,3,'launch','','')$q$, :c), 'rerun after an ok result');
SELECT pg_temp.must_fail($q$UPDATE studio.launch_log SET outcome='failed' WHERE id=1$q$, 'update launch log');
SELECT pg_temp.must_fail($q$DELETE FROM studio.launch_log$q$, 'delete launch log');
SELECT pg_temp.must_fail($q$TRUNCATE studio.launch_log$q$, 'truncate launch log');

-- hash chain links up
SELECT CASE WHEN bool_and(prev_hash = coalesce(lag, repeat('0',64))) AND count(*) = 4 THEN 'CHAIN OK'
            ELSE 'CHAIN BROKEN' END AS chain
FROM (SELECT prev_hash, lag(row_hash) OVER (ORDER BY id) FROM studio.launch_log) s;
SELECT id, seed, attempt, event, outcome, left(row_hash, 12) AS h FROM studio.launch_log ORDER BY id;
