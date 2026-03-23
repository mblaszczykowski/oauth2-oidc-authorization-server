-- DPoP (RFC 9449) has been removed from this server. The column added in V7 is no longer
-- written or read by any code path; dropped rather than left dangling.
ALTER TABLE refresh_tokens DROP COLUMN dpop_jkt;
