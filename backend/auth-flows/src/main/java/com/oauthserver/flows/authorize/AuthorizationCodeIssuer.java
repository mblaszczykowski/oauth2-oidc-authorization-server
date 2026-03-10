package com.oauthserver.flows.authorize;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.port.AuthorizationCodeRepository;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Issues authorization codes — the /authorize-side counterpart to
 * {@link com.oauthserver.flows.AccessTokenIssuer} and
 * {@link com.oauthserver.flows.RefreshTokenIssuer}. This logic (random generation, hashing,
 * TTL, copying PKCE and nonce from the session) used to live directly in the web controller —
 * see ADR-0006.
 */
public final class AuthorizationCodeIssuer {

    private final AuthorizationCodeRepository codeRepository;
    private final Duration codeTtl;
    private final Clock clock;

    public AuthorizationCodeIssuer(AuthorizationCodeRepository codeRepository, Duration codeTtl, Clock clock) {
        this.codeRepository = codeRepository;
        this.codeTtl = codeTtl;
        this.clock = clock;
    }

    /** @return the raw code; only its SHA-256 is ever saved to the store. */
    public String issue(AuthorizationSession session) {
        String rawCode = Hashes.randomToken();
        Instant now = clock.instant();
        AuthorizationCode code = new AuthorizationCode(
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
