-- OIDC Core §2 and §12.2: auth_time is the moment the user AUTHENTICATED, not the moment a
-- token was issued. TokenController previously just passed clock.instant(), so the claim
-- carried zero information — and on the refresh_token grant it jumped forward on every
-- refresh, letting an RP enforcing max_age be kept in a "freshly authenticated" state forever.

ALTER TABLE authorization_codes ADD COLUMN auth_time TIMESTAMPTZ;
ALTER TABLE refresh_tokens ADD COLUMN auth_time TIMESTAMPTZ;

-- Existing rows: the best available approximation is their creation time.
UPDATE authorization_codes SET auth_time = created_at WHERE auth_time IS NULL;
UPDATE refresh_tokens SET auth_time = issued_at WHERE auth_time IS NULL;

ALTER TABLE authorization_codes ALTER COLUMN auth_time SET NOT NULL;
ALTER TABLE refresh_tokens ALTER COLUMN auth_time SET NOT NULL;
