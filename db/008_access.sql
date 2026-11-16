-- Cloudflare Access SSO + TOTP step-up (2026-11-16). Additive and idempotent.
-- sessions.via: how the session was opened ('password' = password [+ TOTP], 'access' = verified Access JWT;
--   an 'access' session is re-checked against the JWT on every request).
-- sessions.stepup_at: last TOTP verification in this session (login with TOTP, or /stepup); GPU approval,
--   publication, resolution, retraction and sign-out-everywhere need it to be recent when SSO is on.
ALTER TABLE studio.sessions ADD COLUMN IF NOT EXISTS via text NOT NULL DEFAULT 'password';
ALTER TABLE studio.sessions ADD COLUMN IF NOT EXISTS stepup_at timestamptz;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'archlab_app') THEN
        GRANT UPDATE (stepup_at) ON studio.sessions TO archlab_app;
    END IF;
END $$;
