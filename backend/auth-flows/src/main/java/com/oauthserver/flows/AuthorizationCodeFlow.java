package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.crypto.Pkce;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.jwt.SignedJwt;

import java.time.Clock;

/**
 * RFC 6749 §4.1 + RFC 7636 (PKCE). Exchanges an authorization code for tokens — the only place
 * where code_verifier is actually cryptographically verified (only the presence of
 * code_challenge is checked at /authorize, see auth-pipeline's PkceValidationHandler).
 */
// Not "final": Spring needs to generate a CGLIB subclass for @Transactional on issueTokens()
// inherited from AbstractTokenFlow (auth-app constructs this bean as a Spring component).
public class AuthorizationCodeFlow extends AbstractTokenFlow<AuthorizationCodeFlowContext, User> {

    private final ClientAuthenticator clientAuthenticator;
    private final AuthorizationCodeRepository codeRepository;
    private final UserRepository userRepository;
    private final AccessTokenIssuer accessTokenIssuer;
    private final RefreshTokenIssuer refreshTokenIssuer;

    public AuthorizationCodeFlow(ClientAuthenticator clientAuthenticator, AuthorizationCodeRepository codeRepository,
                                  UserRepository userRepository, AccessTokenIssuer accessTokenIssuer,
                                  RefreshTokenIssuer refreshTokenIssuer, AuthEventPublisher eventPublisher, Clock clock) {
        super(eventPublisher, clock);
        this.clientAuthenticator = clientAuthenticator;
        this.codeRepository = codeRepository;
        this.userRepository = userRepository;
        this.accessTokenIssuer = accessTokenIssuer;
        this.refreshTokenIssuer = refreshTokenIssuer;
    }

    @Override
    public GrantType grantType() {
        return GrantType.AUTHORIZATION_CODE;
    }

    @Override
    protected AuthorizationCodeFlowContext resolveGrant(TokenRequest request) {
        if (isBlank(request.code()) || isBlank(request.redirectUri())) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "code and redirect_uri are required");
        }
        Client client = clientAuthenticator.authenticate(request.clientId(), request.clientSecret());
        if (!client.supportsGrantType(GrantType.AUTHORIZATION_CODE)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT, "Client does not have the authorization_code grant");
        }

        // Atomic UPDATE...RETURNING (ADR-0005) — under a race, only one call gets a result here.
        AuthorizationCode code = codeRepository.consumeByCodeHash(Hashes.sha256Hex(request.code()))
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_GRANT,
                        "Code unknown, expired, or already used"));

        if (!code.clientId().equals(client.clientId())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Code was issued for a different client");
        }
        if (!code.redirectUri().equals(request.redirectUri())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "redirect_uri does not match the /authorize request");
        }
        if (code.codeChallengeMethod() != CodeChallengeMethod.S256
                || !Pkce.verify(request.codeVerifier(), code.codeChallenge())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "code_verifier does not match code_challenge");
        }
        return new AuthorizationCodeFlowContext(client, code, request.dpopKeyThumbprint());
    }

    @Override
    protected User authenticate(AuthorizationCodeFlowContext context) {
        return userRepository.findById(context.code().userId())
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.SERVER_ERROR, "User referenced by the code no longer exists"));
    }

    @Override
    protected void authorize(User user, AuthorizationCodeFlowContext context) {
        if (!context.client().allowsAllScopes(context.code().scope())) {
            // Defense in depth: in case the client's permissions changed between /authorize and /token.
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "Scope from the code exceeds the client's current permissions");
        }
    }

    @Override
    protected TokenResponse buildTokens(User user, AuthorizationCodeFlowContext context) {
        SignedJwt accessToken = accessTokenIssuer.issue(user.id().toString(), context.client().clientId(),
                context.code().scope(), context.dpopKeyThumbprint());
        IssuedRefreshToken refreshToken = refreshTokenIssuer.issueNew(context.client().clientId(), user.id(),
                context.code().scope(), context.code().authTime(), context.dpopKeyThumbprint());

        publishTokenIssued(context.client().clientId(), user.id().toString(), accessToken.jwtId(), "authorization_code");

        return new TokenResponse(accessToken.compact(),
                accessToken.expiresInSeconds(),
                refreshToken.rawValue(), context.code().scope(), user.id(), context.client().clientId(),
                context.code().nonce(), context.code().authTime());
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
