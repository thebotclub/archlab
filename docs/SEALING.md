# Sealing — how "seal before run" is enforced (review fix #2)

Prompts enforce nothing. Each rule below is code or a database/GitHub rule, with a test that feeds it the forbidden input.

| Rule | Where | Review item | Proven by |
|---|---|---|---|
| Ledger history can't be rewritten: no force-push, no branch deletion, linear history, **no bypass actors** | GitHub ruleset `ledger-append-only` (id 26944998) on `thebotclub/archlab-ledger` | B1.1 | live force-push probe rejected 2026-11-10, master unchanged |
| Seal time is third-party evidence, not a git date: RFC 3161 from 2 independent TSAs (DigiCert, Sectigo; FreeTSA fallback) + OpenTimestamps (Bitcoin) over the commitment | `sealkit/timestamps.py`, `sealkit/ledger.py` | B1.2 | `test_live_rfc3161_and_ots` (network) |
| Ledger only ever holds `sha256(salt‖canonical seal)`; salt + contents revealed only when the owner publishes. Same for private and public projects, so patent material is never disclosed early | `sealkit/commitment.py` | M8 | tamper + wrong-salt + unlinkability tests |
| Two-stage seal. **Seal-1** (after GATE, before BUILD): predictions, seed block, controls, mutation thresholds, decision-script hash. **Seal-2** (after BUILD, before RUN): harness git tree, pinned image digest, eval data hashes, control outputs; must chain to Seal-1 | `sealkit/schema.py` | B2 | chain + unpinned-image tests |
| Controls are declared by the designer in Seal-1 (trivial control, null arm, ≥1 mutation); Seal-2 is refused if a mutation didn't move the metric past its sealed threshold | `validate_seal1/2` | H6 | insensitive-harness test |
| GPU broker refuses any job whose tree/image differ from Seal-2, whose seed is outside the sealed block, or that has no timestamped Seal-2 | `sealkit/gate.py` | B2 | 6 refusal tests |
| No rerun-until-pass: a seed re-runs only after an infra failure **with evidence**, attempts capped by Seal-1 | `gate.py` + DB trigger | H4 | Python + SQL controls |
| No analyst agent: ANALYSE = the Seal-1 decision script, hash-checked, run on raw result files; every result must carry the Seal-2 tree+image; the runner recounts files and rejects a mismatched `n_results` | `sealkit/decide.py` | H3 | edited-script, foreign-result, dropped-seed tests; planted-false claim → REFUTED |
| Seed blocks allocated by the studio, never overlapping across projects | `studio.seed_blocks` (gist exclusion) | H4 | SQL control |
| Launch log: every launch and outcome is a row; UPDATE/DELETE/TRUNCATE refused; rows hash-chained | `studio.launch_log` | H4 | SQL controls + CHAIN OK |

## Pipeline order (replaces ARCHITECTURE §0 steps 5–8)

`GATE → SEAL-1 → BUILD (+ mechanical mutation check) → SEAL-2 → RUN (broker gate) → DECIDE (sealed script) → ATTACK → REPORT`

## Tests

```
python -m pytest -q                 # the sealkit tests (tests/test_sealkit.py), incl. 1 live TSA/OTS test (-m "not network" to skip)
db/test_001_sealing.sql             # run in a scratch DB after db/001_sealing.sql; 9 refusals + chain check
```
Mutation-checked 2026-11-10: disabling the rerun rule or the recount makes the matching test fail.

## Still to wire (lands with the core service, P3)

- Seal service in the core is the only holder of the ledger push credential (B1.3); agent pods never get it.
- OTS upgrade job (pending → Bitcoin-confirmed proofs, a few hours after sealing).
- Mirror the launch-log hash chain head into the ledger with each seal-2 and verdict.
- `archlab_app` DB role with INSERT/SELECT only (grants already in `001_sealing.sql`).

## Evaluation salt and Seal-2 uniqueness (schema v2, archlab-wf-8)

What `tools/verify.py` proves for a v2 project, from public data only:

- **The salt was unknowable while the instrument could change.** Seal-2 names a drand round inside the
  committed document (first round after creation + 60 s + 300 s). Every RFC 3161 stamp of Seal-2 (all
  replies present, chained to the pinned TSA roots only; unknown or unlisted proof files fail) and its Rekor
  entry must be more than 60 s before that round. salt = sha256(seal-2 commitment || round randomness),
  BLS-checked against the pinned drand key (`sealkit/beacon.py`).
- **Seal-1 and Seal-2 are single-shot.** Both are logged in Sigstore Rekor under the pinned operator key
  (`OPERATOR_KEYS` in `sealkit/rekor.py`, also in this public repo): Seal-1 as {seal-1, project, seal-1
  commitment} before anything is built, Seal-2 as {seal-2, project, seal-2 commitment, round} before its
  round, signed by the key Seal-1 names. Every statement is also a link of ONE chain: `seq` counts from 0
  across all projects and `prev` is the sha256 of the statement before it (the core allocates links in
  `studio.operator_chain` and publishes a pending link before allocating the next, so the published chain
  has no gaps). Each logged statement is published in ONE ledger commit as `projects/<id>/seal-N.rekor.json`
  and as the immutable index file `rekor-index/<aa>/<sha256(statement)>.json` (statement preimage + Rekor
  entry). Only entries that verify offline and are signed by the operator key over exactly that statement
  are ever published. If an entry exists, it is published before the core judges it (late, or after a crash
  - it resubmits, and Rekor answers with the same entry), so the core never leaves an orphan behind.
- **The verifier audits every pinned key, for every v2 project, whatever its verdict.** It lists the index
  with the git trees API (subtree by subtree if GitHub truncates), asks Rekor for every entry under each
  pinned key and fetches only entries the index lacks (10 per request). Statements are counted by their
  hash, so a re-encoded copy of a published entry (ECDSA signatures are malleable; anyone can log one) is
  never an orphan. It requires:
  - exactly one Seal-1 statement for the project (before Seal-2 was created) and, if it has a round,
    exactly one Seal-2 statement before it, both signed by the key Seal-1 names;
  - the statement chain published without gaps or forks up to this project's last link;
  - no unpublished statement under any pinned key before the round (a hidden alternative seal would be
    exactly that); later ones are a NOTE;
  - every index file sits under its statement's hash and binds the statement's project to its own record
    path (no decoys under borrowed names); every project logged before the round has exactly one published
    Seal-1 statement;
  - every EARLIER project (logged before this round) is verified from the ledger and listed with its
    verdict: its Seal-1 record must be the commitment its statement logged, its Seal-1 and final records
    must carry two verifying TSA timestamps, and revealed docs must reproduce them. A missing final record
    fails this project once the earlier one is 30 days old (younger: listed NOTE). Earlier projects that
    reached Seal-2 without a decision record that has two verifying TSA timestamps and that its (revealed)
    final commits to are listed loudly as **REACHED SEAL-2 WITHOUT RESULTS** (private ones with a
    timestamped decision are listed as RESULTS PRIVATE):
    abandoning a sealed run and re-running elsewhere cannot be prevented, so it is made public instead;
  - an entry outside its key's validity window is invalid: it counts for no project (so a project that
    relies on one fails) and is otherwise listed as a NOTE;
  - if Rekor or the ledger shows the project reached Seal-2 (a Seal-2 statement, or any `seal-2.*`,
    `beacon.*`, `decision.*` file), the final record must commit to those stages: a STOPPED final cannot
    hide a run. A project that honestly stopped is a NOTE, not a failure; one that stopped after its salt
    was known is printed as **STOPPED AFTER ITS EVALUATION SALT WAS KNOWN**.
  Rekor down = the workflow waits; Seal-2 past its round's deadline stops the project before any run.
- **No downgrade.** Schema v1 (operator-drawn salt, hash in Seal-1) is accepted only for a Seal-1 stamped
  before `V1_CUTOVER_UTC` in `tools/verify.py`, and schema versions are parsed strictly.
- **Nothing left out.** A final record always needs Seal-1; a verdict computed from results also needs
  Seal-2, the decision record, a non-empty launch log and (v2) the beacon. TSA replies verify only under
  their own TSA's pinned root.

Operator key: ECDSA P-256 made with `tools/operator-key.py new <file>` (prints only the public entry for
`OPERATOR_KEYS`). The private half lives ONLY in a Kubernetes Secret in the archlab namespace, mounted
read-only with `defaultMode: 0440` (root-owned, pod fsGroup; never world-readable) into the core as the file named by `ARCHLAB_OPERATOR_KEY_FILE`; never in
the DB, never logged. The core refuses to start if the file is missing, world-accessible or group-writable, not the
current pinned key, or before that key's valid_from.

Rotation: **drain first** - no project may be between Seal-1 and its Seal-2 log entry, because Seal-2 must
be signed by the key Seal-1 named and every entry under the old key must predate the new key's
valid_from (the core stops such a project rather than sign with the new key). Then
`tools/operator-key.py rotate OLD NEW --valid-from <date> --submit` logs the rotation statement {new key
sha256, valid_from} in Rekor under the OLD key; it must be integrated before valid_from (no back-dating),
and a key rotates once (any other statement under it is an orphan). Publish a verify.py with the printed
entry (including its `rotation_record`) appended; old keys stay pinned.

Orphans: `tools/reconcile_rekor.py` (dry run by default; `--apply` publishes) lists entries under the
pinned keys that the index lacks, matches each statement hash against `studio.operator_chain` and
publishes the matches (record + index file). An entry no DB seal explains is reported as a likely operator-key compromise.

Trust assumptions (stated, not proven by the tools):

- **Rekor's search index is complete.** "Every entry under the operator key" comes from
  `/api/v1/index/retrieve`. Rekor's own API definition marks it EXPERIMENTAL and deprecated and says results
  "may be incomplete"; it has no paging (all matches in one reply). An index that omitted an entry could
  hide an orphan. The verifier fails if the index omits this project's own entries, which catches a broken
  index but not a selectively censoring one. The statement chain only covers what is PUBLISHED: it catches
  a published statement that skips or duplicates a link (gap or fork), but a statement signed with the
  operator key and never published (off-chain, or a second statement reusing a link) is caught ONLY by the
  Rekor search. The sound end state is a full scan of the log (a mirror) or a witnessed log, not a search
  API; if Sigstore retires the v1 search API, that becomes necessary.
- **GitHub API:** `verify.py` lists ledger directories with the GitHub API (60 requests/hour
  unauthenticated). Set `GITHUB_TOKEN` (any read-only token) for larger ledgers; it is sent only to
  api.github.com and never printed.
- **The operator key is the operator's only logging key.** A second, unpinned key logs nothing the verifier
  accepts, but the pinned key must not be shared with anything else.
- **drand:** the League of Entropy threshold network does not collude to predict or bias a round.
- **TSAs and Rekor** sign honestly (their keys and roots are pinned).

Honest residual risks (not closed by any of the above):

- An operator can always run private pilots **outside** the system before registering a project; nothing
  here can see work that never touched the ledger.
- An operator can abandon a whole project (even after Seal-2) and run the idea again as a new project.
  That is **visible**, not prevented: every later project's verification lists the earlier project with
  its verdict, and an earlier project that reached Seal-2 without results is listed as REACHED SEAL-2
  WITHOUT RESULTS. One without any final record after 30 days fails later projects until it gets one.
- Whoever holds the operator private key can log entries; unpublished ones make every later project fail
  verification until their preimages are published (denial, never a silent alternative).

## Deploy order (archlab-wf-8)

1. Run the migrations first (`python -m studio.main migrate`, the migration Job): `db/009_verifiability.sql`
   adds the `beacon` stage and `replica_log`. The core refuses to serve with pending
   migrations.
2. Drain or migrate in-flight wf-7 projects (RUNBOOK). `runner.py` changed, so a project already in RUN
   would be refused at launch ("runner changed since Seal-2"). A wf-7 plan resumed before Seal-1 is sealed
   as v2 with tolerance 0 (never as v1).
3. Create the operator key (`tools/operator-key.py new op.pem`), paste the printed entry into
   `OPERATOR_KEYS` in `sealkit/rekor.py` (commit + publish), and create the k8s Secret from `op.pem`
   (e.g. `kubectl -n archlab create secret generic archlab-operator-key --from-file=operator-key.pem=op.pem`),
   mounted read-only with `defaultMode: 0440` (root-owned, pod fsGroup; never world-readable) into the core with `ARCHLAB_OPERATOR_KEY_FILE` pointing at it. Delete `op.pem` locally
   after an offline backup.
4. Deploy the archlab-wf-8 core (needs `py_ecc` and `cryptography`; it refuses to start without `py_ecc`, or
   without a mounted operator key that is the current pinned one).
5. `V1_CUTOVER_UTC` in `tools/verify.py` must not be earlier than the last wf-7 Seal-1's timestamp, or
   that project would fail verification; set it to the deploy time if wf-7 kept sealing after 2026-11-16 13:00Z.
