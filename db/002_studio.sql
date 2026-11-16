-- ArchLab Studio core schema. Applied after 001_sealing.sql. Idempotent.
CREATE SCHEMA IF NOT EXISTS studio;

CREATE TABLE IF NOT EXISTS studio.users (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email      text UNIQUE NOT NULL CHECK (email = lower(email)),
    pw_hash    text NOT NULL,
    role       text NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'member')),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS studio.sessions (
    token_hash text PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES studio.users(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS studio.login_attempts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email text, ip text, ok boolean NOT NULL, at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS studio.projects (
    id          text PRIMARY KEY,
    title       text NOT NULL,
    hypothesis  text NOT NULL,
    visibility  text NOT NULL DEFAULT 'private' CHECK (visibility IN ('private', 'public')),
    mode        text NOT NULL DEFAULT 'normal',          -- normal | replay:<campaign> | fixture:<name>
    status      text NOT NULL DEFAULT 'queued',          -- queued|running|waiting_gate|paused|done|stopped|failed
    stage       text NOT NULL DEFAULT 'FRAME',
    verdict     text,
    family_id   text NOT NULL,
    parent_id   text REFERENCES studio.projects(id),
    owner_id    bigint NOT NULL REFERENCES studio.users(id),
    llm_budget_usd numeric(10,2) NOT NULL DEFAULT 40,
    gpu_budget_usd numeric(10,2) NOT NULL DEFAULT 100,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS studio.project_members (
    project_id text REFERENCES studio.projects(id) ON DELETE CASCADE,
    user_id    bigint REFERENCES studio.users(id) ON DELETE CASCADE,
    role       text NOT NULL CHECK (role IN ('viewer', 'contributor', 'approver')),
    PRIMARY KEY (project_id, user_id)
);

-- Timeline + audit log. Append-only.
CREATE TABLE IF NOT EXISTS studio.events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id text REFERENCES studio.projects(id) ON DELETE CASCADE,
    at         timestamptz NOT NULL DEFAULT clock_timestamp(),
    stage      text,
    kind       text NOT NULL,      -- info|warn|error|gate|seal|audit
    actor      text NOT NULL,      -- system | user:<email> | agent:<role>
    message    text NOT NULL,
    data       jsonb
);
CREATE INDEX IF NOT EXISTS events_project ON studio.events (project_id, id);

-- Every file a stage produced, content-addressed in object storage. Append-only.
CREATE TABLE IF NOT EXISTS studio.artefacts (
    project_id text NOT NULL REFERENCES studio.projects(id) ON DELETE CASCADE,
    name       text NOT NULL,
    sha256     text NOT NULL,
    uri        text NOT NULL,
    bytes      bigint NOT NULL,
    content_type text NOT NULL DEFAULT 'application/octet-stream',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, name)
);

CREATE TABLE IF NOT EXISTS studio.seals (
    project_id  text NOT NULL REFERENCES studio.projects(id),
    stage       text NOT NULL CHECK (stage IN ('seal-1', 'seal-2')),
    commitment  text NOT NULL,
    salt_hex    text NOT NULL,               -- private until the owner publishes
    doc         jsonb NOT NULL,
    record      jsonb NOT NULL,              -- what went to the public ledger
    ledger_commit text,
    sealed_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, stage)
);

CREATE TABLE IF NOT EXISTS studio.spend (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id text REFERENCES studio.projects(id),
    kind       text NOT NULL CHECK (kind IN ('llm', 'gpu', 'gpu_reserved', 'gpu_release')),
    usd        numeric(12,4) NOT NULL,
    detail     jsonb,
    at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS spend_month ON studio.spend (at, kind);

CREATE TABLE IF NOT EXISTS studio.posts (
    project_id   text PRIMARY KEY REFERENCES studio.projects(id),
    status       text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'approved', 'published')),
    title        text NOT NULL,
    summary      text NOT NULL,
    body_md      text NOT NULL,
    approved_by  text,
    published_at timestamptz,
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS studio.gpu_leases (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id  text NOT NULL REFERENCES studio.projects(id),
    seed        bigint NOT NULL,
    attempt     int NOT NULL,
    provider    text NOT NULL,
    instance_id text,
    profile     text NOT NULL,
    rate_usd_h  numeric(8,4) NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    ended_at    timestamptz,
    end_reason  text
);

DROP TRIGGER IF EXISTS events_append_only ON studio.events;
CREATE TRIGGER events_append_only BEFORE UPDATE OR DELETE ON studio.events
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS artefacts_append_only ON studio.artefacts;
CREATE TRIGGER artefacts_append_only BEFORE UPDATE OR DELETE ON studio.artefacts
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
DROP TRIGGER IF EXISTS seals_append_only ON studio.seals;
CREATE TRIGGER seals_append_only BEFORE UPDATE OR DELETE ON studio.seals
    FOR EACH ROW EXECUTE FUNCTION studio.append_only();
