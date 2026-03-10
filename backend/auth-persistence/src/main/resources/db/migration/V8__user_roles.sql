-- /admin/** was gated by a single shared API key: one secret, held by everyone who could reach
-- the console, with no notion of WHO acted. Every audit row an admin action produced was
-- therefore attributable to "whoever had the key".
--
-- Roles make the admin surface answer to a user, so an access token carries an identity and the
-- audit trail names a person. Existing users get the empty array: nobody is silently promoted by
-- a migration.
ALTER TABLE users ADD COLUMN roles TEXT[] NOT NULL DEFAULT '{}';

-- Every /admin/** request resolves the caller's roles, so this is on the hot path for the
-- console rather than an occasional lookup.
CREATE INDEX idx_users_roles ON users USING GIN (roles);
