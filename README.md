# ArchLab Studio

ArchLab Studio runs machine-learning experiments under a pre-registration discipline. You pose a hypothesis. The studio frames it and checks prior work. It then **seals** the plan before any result exists: the predictions, the seed block, the controls and the decision script are fixed in advance. Next it builds the harness, seals the exact code and image, runs the experiment on guarded compute, and applies the sealed decision script to the raw results. Independent reviewer models then attack the outcome, and the studio returns a verdict with its evidence.

Every seal is a hash commitment published to a public append-only ledger ([`thebotclub/archlab-ledger`](https://github.com/thebotclub/archlab-ledger)) and timestamped by two independent RFC 3161 authorities plus OpenTimestamps (Bitcoin). When a project is published, its salts and sealed documents are revealed, so anyone can check them against the commitments.

## Verify a published result

You need Python 3.12+ and `openssl` on your PATH (`pip install py_ecc cryptography opentimestamps-client` for every check offline). Nothing else from this repo needs to be running.

```
python tools/verify.py <project-id>          # e.g. p20261111-abcdef
python tools/verify.py <project-id> --ledger thebotclub/archlab-ledger --branch master
```

`verify.py` reads only public ledger files and checks that:

1. each revealed stage (seal-1, seal-2, decision, final) hashes to its committed value, and both RFC 3161 timestamp replies verify over that commitment;
2. the stages chain correctly (seal-2 → seal-1, decision → seal-1 + seal-2, final → all three);
3. the decision script that ran is the one Seal-1 committed to;
4. every result file hashes to the value in the decision record and in the launch log;
5. every launch-log row recomputes, and the set of rows matches the final record;
6. the evaluation salt matches its commitment (v1), or (v2) was derived from the public drand round named inside Seal-2, which did not exist when Seal-2 was timestamped and logged once in Sigstore Rekor;
7. re-running the sealed decision script on the revealed results gives the committed verdict.

Exit code 0 means every check passed. Details of each rule are in `docs/SEALING.md`.

## What this does and does not claim

**We claim:**

- The plan, the decision rule and the code were fixed before the published run, and this can be proven. The commitments carry third-party timestamps that predate the results.
- For projects sealed under the beacon-derived salt scheme (v2): the operator could not have known the evaluation salt before sealing, because it is derived from a public drand round that did not yet exist at seal time, and the sealed instrument was logged once in Sigstore Rekor before that round.
- Abandoning a project after its salt was known and re-registering it is not prevented, but it is publicly visible: `verify.py` lists every earlier project and flags any that reached Seal-2 without published results.
- Anyone can check all of the above with one tool (`tools/verify.py`) and public data.

**We do not claim:**

- that a verified result is *correct*. Verification shows the rules were followed, not that the hypothesis, harness or statistics are right;
- that the system is trustless, decentralised or tamper-proof. The operator runs the infrastructure, and the ledger and timestamps only bound what the operator could have changed afterwards;
- that no pilot or exploratory runs happened before a sealed run. Sealing covers the published run, not everything that came before it;
- bit-for-bit reproducibility on GPUs. Re-runs on different hardware or drivers may differ within tolerance.

## Layout

| Path | What it is |
|---|---|
| `sealkit/` | commitments, canonical JSON, timestamps, the seal schema, the broker gate and the sealed decision runner |
| `studio/` | the core service: workflow, web app, compute broker, reviewers, calibration canaries |
| `runtime/` | the experiment runner and the run-image contract (`runtime/CONTRACT.md`) |
| `db/` | database schema, including the append-only ledgers |
| `fixtures/` | calibration canaries and replay fixtures used by the tests |
| `tools/verify.py` | the independent verifier |
| `tools/secret_scan.py`, `tools/export_public.py` | how this public tree is produced from the private operations repo |

Some calibration canaries are held back so that reviewer models cannot have seen them; `fixtures/canaries/PRIVATE.json` records how many. Deployment manifests and operator runbooks live in a private operations repo.

## Tests

```
pip install -r requirements-core.txt pytest
python -m pytest -q          # network tests (live TSAs / OpenTimestamps) are opt-in: -m network
```

## Licence

Code is licensed under Apache-2.0 ([`LICENSE`](LICENSE)); third-party notices are in [`NOTICE`](NOTICE). The datasets used by the run image have their own licences ([`DATA-NOTICE.md`](DATA-NOTICE.md)). To report a security issue, see [`SECURITY.md`](SECURITY.md).

ArchLab Studio is built and operated by The Bot Club Pty Ltd (ABN 99 695 980 226), Melbourne, Australia — https://thebot.club.

Details and residual risks: [`docs/SEALING.md`](docs/SEALING.md).

Trust assumptions: Rekor's search index is the only enumeration of entries under the operator key pinned in `sealkit/rekor.py`, and Rekor marks that endpoint deprecated and possibly incomplete; drand's League of Entropy does not collude; the TSAs and Rekor sign honestly.
