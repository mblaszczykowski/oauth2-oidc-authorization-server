package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Opaque refresh token (deliberately NOT a JWT — see ADR-0002). {@code familyId} ties
 * together the whole rotation chain: it's the key to reuse detection (ADR-0002) — if
 * someone uses a token that already has a successor (i.e. {@code revoked=true} because of
 * {@link RevocationReason#ROTATED}), the whole family is invalidated, not just that token.
 */
public record RefreshToken(
        UUID id,
        String tokenHash,
        UUID familyId,
        UUID parentTokenId,
        String clientId,
        UUID userId,
        Set<String> scope,
        Instant issuedAt,
        /** The moment the FIRST token in the family was issued — copied on every rotation
         *  (a deliberate denormalization), so the absolute 30-day limit can be enforced
         *  without an extra query. */
        Instant familyIssuedAt,
        /** The moment of the ORIGINAL authentication — copied on every rotation, so the ID
         *  Token issued on refresh carries the real auth_time (OIDC Core §12.2), not the
         *  moment of issuance. Without this, an RP enforcing max_age could be kept
         *  "freshly logged in" indefinitely.
         *  <p>
         *  Declared BEFORE expiresAt to match the column order in refresh_tokens and every
         *  construction site. It previously came after, and every one of the six callers passed
         *  the two the other way round — so the values were written into each other's columns.
         *  The adapter mapped them back symmetrically on read, which is why the flows behaved
         *  correctly and nothing failed: the damage was confined to the stored rows, where
         *  retention and any operator query read expires_at and got an authentication time. */
        Instant authTime,
        Instant expiresAt,
        boolean revoked,
        RevocationReason revokedReason,
        /** RFC 9449 {@code cnf.jkt} this token is bound to, or {@code null} for a bearer token.
         *  A bound refresh token may only be exchanged by proving possession of the same key. */
        String dpopKeyThumbprint
) {

    public RefreshToken {
        scope = Set.copyOf(scope);
    }

    public boolean isExpired(Instant now) {
        return now.isAfter(expiresAt);
    }
}
