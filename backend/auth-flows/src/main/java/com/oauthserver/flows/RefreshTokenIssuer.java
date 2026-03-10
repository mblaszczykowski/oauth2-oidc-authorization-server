package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.port.RefreshTokenRepository;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Creation and rotation of refresh tokens (ADR-0002). {@code idleTtl} is the "unused" window,
 * refreshed on every rotation; {@code absoluteTtl} is a hard ceiling for the whole family,
 * counted from the first issuance — rotation NEVER extends a token past that ceiling.
 */
public final class RefreshTokenIssuer {

    private final RefreshTokenRepository repository;
    private final String tokenPepper;
    private final Duration idleTtl;
    private final Duration absoluteTtl;
    private final Clock clock;

    public RefreshTokenIssuer(RefreshTokenRepository repository, String tokenPepper,
                        Duration idleTtl, Duration absoluteTtl, Clock clock) {
        this.repository = repository;
        this.tokenPepper = tokenPepper;
        this.idleTtl = idleTtl;
        this.absoluteTtl = absoluteTtl;
        this.clock = clock;
    }

    /** First token in a new family (e.g. from the authorization_code flow). */
    IssuedRefreshToken issueNew(String clientId, UUID userId, Set<String> scope, Instant authTime,
                                 String dpopKeyThumbprint) {
        Instant now = clock.instant();
        String raw = Hashes.randomToken();
        String hash = Hashes.hmacSha256Hex(tokenPepper, raw);
        UUID familyId = UUID.randomUUID();

        RefreshToken token = new RefreshToken(UUID.randomUUID(), hash, familyId, null, clientId, userId,
                scope, now, now, authTime, now.plus(idleTtl), false, null, dpopKeyThumbprint);
        repository.save(token);
        return new IssuedRefreshToken(raw, token);
    }

    /** Rotation: old token -> ROTATED, the new one inherits family_id, familyIssuedAt, and authTime. */
    IssuedRefreshToken rotate(RefreshToken current, Set<String> scope) {
        Instant now = clock.instant();
        repository.markRevoked(current.id(), RevocationReason.ROTATED);

        Instant absoluteCap = current.familyIssuedAt().plus(absoluteTtl);
        Instant expiresAt = now.plus(idleTtl).isBefore(absoluteCap) ? now.plus(idleTtl) : absoluteCap;

        String raw = Hashes.randomToken();
        String hash = Hashes.hmacSha256Hex(tokenPepper, raw);
        // authTime is copied, not refreshed: rotation is not a re-authentication.
        RefreshToken next = new RefreshToken(UUID.randomUUID(), hash, current.familyId(), current.id(),
                current.clientId(), current.userId(), scope, now, current.familyIssuedAt(),
                current.authTime(), expiresAt, false, null, current.dpopKeyThumbprint());
        repository.save(next);
        return new IssuedRefreshToken(raw, next);
    }
}
