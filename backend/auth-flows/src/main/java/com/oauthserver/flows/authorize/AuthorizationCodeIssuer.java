package com.oauthserver.flows.authorize;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

public final class AuthorizationCodeIssuer {

  private final AuthorizationCodeRepository codeRepository;
  private final Duration codeTtl;
  private final Clock clock;

  public AuthorizationCodeIssuer(
      AuthorizationCodeRepository codeRepository, Duration codeTtl, Clock clock) {
    this.codeRepository = codeRepository;
    this.codeTtl = codeTtl;
    this.clock = clock;
  }

  public String issue(AuthorizationSession session) {
    String rawCode = Hashes.randomToken();
    Instant now = clock.instant();
    AuthorizationCode code =
        new AuthorizationCode(
            UUID.randomUUID(),
            Hashes.sha256Hex(rawCode),
            session.clientId(),
            session.userId(),
            session.redirectUri(),
            session.requestedScope(),
            session.codeChallenge(),
            session.codeChallengeMethod(),
            session.nonce(),
            session.authenticatedAt(),
            false,
            now.plus(codeTtl),
            now);
    codeRepository.save(code);
    return rawCode;
  }
}
