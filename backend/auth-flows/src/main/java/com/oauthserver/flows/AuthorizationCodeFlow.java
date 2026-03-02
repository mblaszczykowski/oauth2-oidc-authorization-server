package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.crypto.Pkce;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.jwt.SignedJwt;

import java.time.Clock;
import java.time.Duration;
import java.util.Map;

/**
 * RFC 6749 §4.1 + RFC 7636 (PKCE). Wymiana authorization code na tokeny — jedyne miejsce,
 * gdzie code_verifier jest faktycznie weryfikowany kryptograficznie (na /authorize sprawdzana
 * jest tylko obecność code_challenge, patrz auth-pipeline PkceValidationHandler).
 */
// Nie "final": Spring musi wygenerować podklasę CGLIB dla @Transactional na issueTokens()
// odziedziczonym z AbstractTokenFlow (auth-app konstruuje ten bean jako komponent Springa).
public class AuthorizationCodeFlow extends AbstractTokenFlow<AuthorizationCodeFlowContext, User> {

    private final ClientAuthenticator clientAuthenticator;
    private final AuthorizationCodeRepository codeRepository;
    private final UserRepository userRepository;
    private final AccessTokenIssuer accessTokenIssuer;
    private final RefreshTokenIssuer refreshTokenIssuer;
    private final AuthEventPublisher eventPublisher;
    private final Clock clock;

    public AuthorizationCodeFlow(ClientAuthenticator clientAuthenticator, AuthorizationCodeRepository codeRepository,
                                  UserRepository userRepository, AccessTokenIssuer accessTokenIssuer,
                                  RefreshTokenIssuer refreshTokenIssuer, AuthEventPublisher eventPublisher, Clock clock) {
        this.clientAuthenticator = clientAuthenticator;
        this.codeRepository = codeRepository;
        this.userRepository = userRepository;
        this.accessTokenIssuer = accessTokenIssuer;
        this.refreshTokenIssuer = refreshTokenIssuer;
        this.eventPublisher = eventPublisher;
        this.clock = clock;
    }

    @Override
    public GrantType grantType() {
        return GrantType.AUTHORIZATION_CODE;
    }

    @Override
    protected AuthorizationCodeFlowContext validate(TokenRequest request) {
        if (isBlank(request.code()) || isBlank(request.redirectUri())) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "code i redirect_uri są wymagane");
        }
        Client client = clientAuthenticator.authenticate(request.clientId(), request.clientSecret());
        if (!client.supportsGrantType(GrantType.AUTHORIZATION_CODE)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT, "Klient nie ma authorization_code grant");
        }

        // Atomowe UPDATE...RETURNING (plan.md §6.3) — przy wyścigu tylko jedno wywołanie dostanie tu wynik.
        AuthorizationCode code = codeRepository.consumeByCodeHash(Hashes.sha256Hex(request.code()))
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_GRANT,
                        "Kod nieznany, wygasły albo już użyty"));

        if (!code.clientId().equals(client.clientId())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Kod wydany dla innego klienta");
        }
        if (!code.redirectUri().equals(request.redirectUri())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "redirect_uri nie zgadza się z żądaniem /authorize");
        }
        if (code.codeChallengeMethod() != com.oauthserver.core.model.CodeChallengeMethod.S256
                || !Pkce.verify(request.codeVerifier(), code.codeChallenge())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "code_verifier nie pasuje do code_challenge");
        }
        return new AuthorizationCodeFlowContext(client, code);
    }

    @Override
    protected User authenticate(AuthorizationCodeFlowContext context) {
        return userRepository.findById(context.code().userId())
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.SERVER_ERROR, "Użytkownik z kodu nie istnieje"));
    }

    @Override
    protected void authorize(User user, AuthorizationCodeFlowContext context) {
        if (!context.client().allowsAllScopes(context.code().scope())) {
            // Obrona w głębi: gdyby uprawnienia klienta zmieniły się między /authorize a /token.
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "Scope z kodu wykracza poza aktualne uprawnienia klienta");
        }
    }

    @Override
    protected TokenResponse buildTokens(User user, AuthorizationCodeFlowContext context) {
        SignedJwt accessToken = accessTokenIssuer.issue(user.id().toString(), context.client().clientId(),
                context.code().scope(), Map.of("client_id", context.client().clientId()));
        IssuedRefreshToken refreshToken = refreshTokenIssuer.issueNew(context.client().clientId(), user.id(), context.code().scope());

        eventPublisher.publish(new AuthEvent.TokenIssued(context.client().clientId(), user.id().toString(),
                accessToken.jwtId(), "authorization_code", clock.instant()));

        return new TokenResponse(accessToken.compact(),
                Duration.between(accessToken.issuedAt(), accessToken.expiresAt()).toSeconds(),
                refreshToken.rawValue(), context.code().scope(), user.id(), context.client().clientId(), context.code().nonce());
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
