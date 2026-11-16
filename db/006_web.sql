-- Web tier hardening (architecture review 2026-11-11: H9, M1, L2, C1.4 retract). Idempotent.

-- M1: TOTP second factor. totp_last_step makes each 30 s code single-use.
ALTER TABLE studio.users ADD COLUMN IF NOT EXISTS totp_secret text;
ALTER TABLE studio.users ADD COLUMN IF NOT EXISTS totp_last_step bigint;

-- Password accepted, waiting for the TOTP code. Short-lived, single-use, hashed like sessions.
CREATE TABLE IF NOT EXISTS studio.mfa_challenges (
    token_hash text PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES studio.users(id) ON DELETE CASCADE,
    ip         text,
    tries      int NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- M1: scoped API tokens for the operator driver (read | operate). Only the sha256 is stored.
CREATE TABLE IF NOT EXISTS studio.api_tokens (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES studio.users(id) ON DELETE CASCADE,
    token_hash text UNIQUE NOT NULL,
    scope      text NOT NULL CHECK (scope IN ('read', 'operate')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);

-- M1: session revocation by user, throttle lookups by time window.
CREATE INDEX IF NOT EXISTS sessions_user ON studio.sessions (user_id);
CREATE INDEX IF NOT EXISTS login_attempts_at ON studio.login_attempts (at);

-- C1.4: a published post can be retracted (the site build only takes approved/published posts).
ALTER TABLE studio.posts DROP CONSTRAINT IF EXISTS posts_status_check;
ALTER TABLE studio.posts ADD CONSTRAINT posts_status_check
    CHECK (status IN ('draft', 'approved', 'published', 'retracted'));

-- App role grants for the new objects (role created by the deploy; skipped if it does not exist).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'archlab_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON studio.mfa_challenges TO archlab_app;
        GRANT SELECT, INSERT ON studio.api_tokens TO archlab_app;
        GRANT UPDATE (revoked_at) ON studio.api_tokens TO archlab_app;
        GRANT UPDATE (totp_secret, totp_last_step) ON studio.users TO archlab_app;
    END IF;
END $$;
