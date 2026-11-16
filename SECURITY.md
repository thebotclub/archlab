# Security policy

## Reporting a vulnerability

Please report security issues privately through **GitHub Security Advisories**: open the repository's *Security* tab and choose *Report a vulnerability*. Do not open a public issue or pull request for a security problem.

Please include what you found, how to reproduce it, and what an attacker could do with it. We aim to acknowledge reports within 5 working days.

## In scope

- Ways to make `tools/verify.py` accept a result that breaks the sealing rules. Examples: a seal written after the results, a changed decision script, results that do not hash, a broken chain, or a salt that does not match its commitment.
- Ways to run, or re-run, an experiment outside its sealed tree, image or seed block without that showing up in the ledger or the launch log.
- Credential or data exposure from the studio service or from this repository.

## Out of scope

- Findings that need the operator's own credentials. The operator is trusted to run the infrastructure (see "What this does and does not claim" in `README.md`). Reports showing that the operator could cheat *without* the public evidence revealing it are in scope.
- Denial of service against the public ledger host or the timestamp authorities.
