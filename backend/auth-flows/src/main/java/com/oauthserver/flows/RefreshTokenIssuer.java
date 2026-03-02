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
 * Tworzenie i rotacja refresh tokenów (plan.md §6.4). {@code idleTtl} to okno "nieużywania"
 * odświeżane przy każdej rotacji; {@code absoluteTtl} to twardy sufit dla całej rodziny liczony
 * od pierwszego wydania — rotacja NIGDY nie przedłuża tokena poza ten sufit.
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

    /** Pierwszy token w nowej rodzinie (np. z authorization_code flow). */
    IssuedRefreshToken issueNew(String clientId, UUID userId, Set<String> scope, Instant authTime) {
        Instant now = clock.instant();
        String raw = Hashes.randomToken();
        String hash = Hashes.hmacSha256Hex(tokenPepper, raw);
        UUID familyId = UUID.randomUUID();

        RefreshToken token = new RefreshToken(UUID.randomUUID(), hash, familyId, null, clientId, userId,
                scope, now, now, authTime, now.plus(idleTtl), false, null);
        repository.save(token);
        return new IssuedRefreshToken(raw, token);
    }

    /** Rotacja: stary token -> ROTATED, nowy dziedziczy family_id, familyIssuedAt i authTime. */
    IssuedRefreshToken rotate(RefreshToken current, Set<String> scope) {
        Instant now = clock.instant();
        repository.markRevoked(current.id(), RevocationReason.ROTATED);

        Instant absoluteCap = current.familyIssuedAt().plus(absoluteTtl);
        Instant expiresAt = now.plus(idleTtl).isBefore(absoluteCap) ? now.plus(idleTtl) : absoluteCap;

        String raw = Hashes.randomToken();
        String hash = Hashes.hmacSha256Hex(tokenPepper, raw);
        // authTime kopiowany, nie odświeżany: rotacja nie jest ponownym uwierzytelnieniem.
        RefreshToken next = new RefreshToken(UUID.randomUUID(), hash, current.familyId(), current.id(),
                current.clientId(), current.userId(), scope, now, current.familyIssuedAt(),
                current.authTime(), expiresAt, false, null);
        repository.save(next);
        return new IssuedRefreshToken(raw, next);
    }
}
