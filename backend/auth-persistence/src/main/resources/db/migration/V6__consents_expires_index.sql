-- consents.expires_at had no supporting index. purge_expired_authorization_data() (see
-- V4__retention.sql) runs `DELETE FROM consents WHERE expires_at < now()` on a daily schedule
-- under an advisory lock. authorization_codes and refresh_tokens both got an expires_at index
-- in V2__integrity_and_indexes.sql (idx_codes_expires, idx_refresh_expires) at the same time as
-- that same purge function's other predicates — consents was simply missed, leaving its half of
-- the daily purge doing a full table scan.
CREATE INDEX idx_consents_expires ON consents(expires_at);
