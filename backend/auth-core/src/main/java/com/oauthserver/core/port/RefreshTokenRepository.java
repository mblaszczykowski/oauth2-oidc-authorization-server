package com.oauthserver.core.port;

import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;

import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository {

    RefreshToken save(RefreshToken token);

    /** Locks the row ({@code SELECT ... FOR UPDATE}) for the duration of the caller's open
     *  transaction — required for rotation + reuse detection (ADR-0002) to be safe under
     *  concurrent requests using the same token. Use ONLY when the caller itself is about to
     *  modify that specific row in the SAME transaction — {@link #revokeFamily} runs in an
     *  INDEPENDENT transaction (REQUIRES_NEW), and trying to update a row locked here from
     *  within it will deadlock (a bug found and fixed during audit — see
     *  {@link #findByTokenHash}, which is the right choice for admin revocation). */
    Optional<RefreshToken> findByTokenHashForUpdate(String tokenHash);

    /** A plain read, with NO lock — for a one-off check/revocation (RFC 7009), where there's
     *  no need (and it's not allowed, see {@link #findByTokenHashForUpdate}) to hold a lock
     *  across a call to {@link #revokeFamily}. */
    Optional<RefreshToken> findByTokenHash(String tokenHash);

    /** Joins the caller's transaction — use when the revocation SHOULD be rolled back along
     *  with it (e.g. the old token during rotation: a failed rotation shouldn't revoke the
     *  old token). When the revocation must survive the request being rejected, use
     *  {@link #revokeIndependently} instead. */
    void markRevoked(UUID tokenId, RevocationReason reason);

    /** Revocation in an INDEPENDENT transaction (REQUIRES_NEW) — survives the caller's
     *  rollback. For paths that mark a token and immediately throw an exception rejecting
     *  the request.
     *  @return the number of rows actually changed (0 if the token was already revoked) */
    int revokeIndependently(UUID tokenId, RevocationReason reason);

    /** Revokes ALL not-yet-revoked tokens in the family — reuse detection. Runs in an
     *  INDEPENDENT transaction, so it survives the caller's rollback.
     *  <p>
     *  CALLER CONTRACT: must not hold a {@code FOR UPDATE} lock on any NOT-yet-revoked row
     *  in this family — the inner transaction would block on a lock held by its own outer
     *  transaction, and Postgres won't recognize that as a deadlock. {@link #findByTokenHashForUpdate}
     *  + this method are safe only because reuse detection locks a row that ALREADY has
     *  revoked = true. */
    int revokeFamily(UUID familyId, RevocationReason reason);
}
