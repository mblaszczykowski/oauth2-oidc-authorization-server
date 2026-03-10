-- Integrity and index fixes found during the audit.

-- 1. EXACTLY ONE active signing key.
--    rotate() did save(new ACTIVE) and updateStatus(old -> RETIRING) as two independent
--    transactions. A failure between them (or a second instance doing the same thing) left
--    two ACTIVE keys permanently: rotate() only ever degrades one, so the ACTIVE population
--    never shrank back down and rotation silently stopped achieving anything.
--    A partial unique index makes the loser of the race get an error instead of a duplicate.
CREATE UNIQUE INDEX idx_signing_keys_single_active
    ON signing_keys ((true)) WHERE status = 'ACTIVE';

-- 2. ON DELETE behavior for foreign keys.
--    Every FK was NO ACTION, so a client that had ever issued a code or token was
--    undeletable — DELETE /admin/clients failed on the constraint.
ALTER TABLE authorization_codes DROP CONSTRAINT authorization_codes_client_id_fkey;
ALTER TABLE authorization_codes ADD CONSTRAINT authorization_codes_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE;

ALTER TABLE authorization_codes DROP CONSTRAINT authorization_codes_user_id_fkey;
ALTER TABLE authorization_codes ADD CONSTRAINT authorization_codes_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_tokens_client_id_fkey;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_tokens_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE;

ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_tokens_user_id_fkey;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_tokens_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

-- parent_token_id: SET NULL, not CASCADE. The rotation chain is history, not ownership —
-- deleting an ancestor shouldn't delete its descendants.
ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_tokens_parent_token_id_fkey;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_tokens_parent_token_id_fkey
    FOREIGN KEY (parent_token_id) REFERENCES refresh_tokens(id) ON DELETE SET NULL;

ALTER TABLE consents DROP CONSTRAINT consents_client_id_fkey;
ALTER TABLE consents ADD CONSTRAINT consents_client_id_fkey
    FOREIGN KEY (client_id) REFERENCES clients(client_id) ON DELETE CASCADE;

ALTER TABLE consents DROP CONSTRAINT consents_user_id_fkey;
ALTER TABLE consents ADD CONSTRAINT consents_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

-- 3. Indexes on FK columns.
--    Postgres does NOT create these automatically on the referencing side, so every parent
--    deletion did a full scan of each child table. These same indexes also back data
--    retention/cleanup (see the retention migration).
CREATE INDEX idx_codes_client ON authorization_codes(client_id);
CREATE INDEX idx_codes_user ON authorization_codes(user_id);
CREATE INDEX idx_codes_expires ON authorization_codes(expires_at);
CREATE INDEX idx_refresh_client ON refresh_tokens(client_id);
CREATE INDEX idx_refresh_user ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_parent ON refresh_tokens(parent_token_id);
CREATE INDEX idx_refresh_expires ON refresh_tokens(expires_at);
CREATE INDEX idx_consents_client ON consents(client_id);

-- 4. Dropping redundant partial indexes.
--    Both columns already have UNIQUE, i.e. a unique btree index. An equality query on a
--    unique column gains nothing from an extra partial index — and idx_refresh_lookup was
--    outright UNUSABLE: both lookup methods query `WHERE token_hash = ?` with no
--    `revoked = false` predicate, so the planner could never use it. All that was left was
--    the write cost on the hottest insert path.
DROP INDEX idx_auth_codes_lookup;
DROP INDEX idx_refresh_lookup;

-- 5. Deterministic signing-key selection.
--    findFirstByStatus had no ORDER BY, so with two ACTIVE keys, which one actually signed
--    depended on whatever order Postgres happened to return them in.
CREATE INDEX idx_signing_keys_status_active_from ON signing_keys(status, active_from DESC);
