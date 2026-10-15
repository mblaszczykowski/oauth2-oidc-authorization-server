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

public final class RefreshTokenIssuer {

  private final RefreshTokenRepository repository;
  private final String tokenPepper;
  private final Duration idleTtl;
  private final Duration absoluteTtl;
  private final Clock clock;

  public RefreshTokenIssuer(
      RefreshTokenRepository repository,
      String tokenPepper,
      Duration idleTtl,
      Duration absoluteTtl,
      Clock clock) {
    this.repository = repository;
    this.tokenPepper = tokenPepper;
    this.idleTtl = idleTtl;
    this.absoluteTtl = absoluteTtl;
    this.clock = clock;
  }

  IssuedRefreshToken issueNew(String clientId, UUID userId, Set<String> scope, Instant authTime) {
    Instant now = clock.instant();
    String raw = Hashes.randomToken();
    String hash = Hashes.hmacSha256Hex(tokenPepper, raw);
    UUID familyId = UUID.randomUUID();

    RefreshToken token =
        new RefreshToken(
            UUID.randomUUID(),
            hash,
            familyId,
            null,
            clientId,
            userId,
            scope,
            now,
            now,
            authTime,
            now.plus(idleTtl.compareTo(absoluteTtl) <= 0 ? idleTtl : absoluteTtl),
            false,
            null);
    repository.save(token);
    return new IssuedRefreshToken(raw, token);
  }

  IssuedRefreshToken rotate(RefreshToken current, Set<String> scope) {
    Instant now = clock.instant();
    if (isFamilyExpired(current, now)) {
      throw new com.oauthserver.core.exception.OAuthException(
          com.oauthserver.core.exception.OAuthErrorCode.INVALID_GRANT,
          "The refresh token family has expired");
    }
    repository.markRevoked(current.id(), RevocationReason.ROTATED);

    Instant absoluteCap = current.familyIssuedAt().plus(absoluteTtl);
    Instant expiresAt = now.plus(idleTtl).isBefore(absoluteCap) ? now.plus(idleTtl) : absoluteCap;

    String raw = Hashes.randomToken();
    String hash = Hashes.hmacSha256Hex(tokenPepper, raw);

    RefreshToken next =
        new RefreshToken(
            UUID.randomUUID(),
            hash,
            current.familyId(),
            current.id(),
            current.clientId(),
            current.userId(),
            scope,
            now,
            current.familyIssuedAt(),
            current.authTime(),
            expiresAt,
            false,
            null);
    repository.save(next);
    return new IssuedRefreshToken(raw, next);
  }

  boolean isFamilyExpired(RefreshToken token, Instant now) {
    return !now.isBefore(token.familyIssuedAt().plus(absoluteTtl));
  }
}
