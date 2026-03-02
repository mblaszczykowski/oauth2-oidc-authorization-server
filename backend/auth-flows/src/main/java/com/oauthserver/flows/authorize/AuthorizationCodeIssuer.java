package com.oauthserver.flows.authorize;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.AuthorizationSession;
import com.oauthserver.core.port.AuthorizationCodeRepository;

import java.time.Clock;
import java.time.Duration;
import java.util.UUID;

/**
 * Wydawanie authorization code — odpowiednik {@link com.oauthserver.flows.AccessTokenIssuer}
 * i {@link com.oauthserver.flows.RefreshTokenIssuer} po stronie /authorize. Wcześniej ta
 * logika (losowanie, hashowanie, TTL, przepisanie PKCE i nonce z sesji) siedziała wprost
 * w kontrolerze web — patrz ADR-0006.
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

    /** @return surowy kod; w bazie zapisywany jest wyłącznie jego SHA-256. */
    public String issue(AuthorizationSession session) {
        String rawCode = Hashes.randomToken();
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
                clock.instant().plus(codeTtl),
                clock.instant());
        codeRepository.save(code);
        return rawCode;
    }
}
