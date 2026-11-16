-- Bitcoin-attested OpenTimestamps proofs added to the ledger after the fact (seals stay immutable).
CREATE TABLE IF NOT EXISTS studio.ots_upgrades (
    project_id    text NOT NULL,
    stage         text NOT NULL,
    path          text NOT NULL,
    ledger_commit text,
    at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, stage)
);
