-- RFC 9449 §5: a refresh token issued to a client that used DPoP is bound to that client's key,
-- exactly like the access token. Without it the binding would be trivially escapable — an
-- attacker who stole a refresh token could simply exchange it WITHOUT a proof and receive a
-- fresh, unbound access token, which is the whole guarantee undone in one request.
--
-- Nullable on purpose: a client that never sent a proof gets ordinary bearer tokens, and its
-- rows carry NULL here.
ALTER TABLE refresh_tokens ADD COLUMN dpop_jkt VARCHAR(64);
