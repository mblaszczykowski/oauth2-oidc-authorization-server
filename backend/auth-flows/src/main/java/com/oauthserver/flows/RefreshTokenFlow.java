package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.SignedJwt;

import java.time.Clock;
import java.time.Instant;
import java.util.Set;

/**
 * RFC 6749 §6 + RFC 9700 (BCP 240). To jest implementacja reuse detection z plan.md §6.4:
 * refresh token, który ma już następcę (revoked=true, powód ROTATED) i mimo to zostaje użyty
 * ponownie, powoduje unieważnienie CAŁEJ rodziny — sygnał, że token wyciekł i jest używany
 * równolegle przez atakującego i legalnego użytkownika.
 */
// Nie "final" — patrz komentarz w AuthorizationCodeFlow (CGLIB proxy dla @Transactional).
public class RefreshTokenFlow extends AbstractTokenFlow<RefreshTokenFlowContext, User> {

    private final ClientAuthenticator clientAuthenticator;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository;
    private final AccessTokenIssuer accessTokenIssuer;
    private final RefreshTokenIssuer refreshTokenIssuer;
    private final AuthEventPublisher eventPublisher;
    private final String tokenPepper;
    private final Clock clock;

    public RefreshTokenFlow(ClientAuthenticator clientAuthenticator, RefreshTokenRepository refreshTokenRepository,
                             UserRepository userRepository, AccessTokenIssuer accessTokenIssuer,
                             RefreshTokenIssuer refreshTokenIssuer, AuthEventPublisher eventPublisher,
                             String tokenPepper, Clock clock) {
        this.clientAuthenticator = clientAuthenticator;
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
        this.accessTokenIssuer = accessTokenIssuer;
        this.refreshTokenIssuer = refreshTokenIssuer;
        this.eventPublisher = eventPublisher;
        this.tokenPepper = tokenPepper;
        this.clock = clock;
    }

    @Override
    public GrantType grantType() {
        return GrantType.REFRESH_TOKEN;
    }

    @Override
    protected RefreshTokenFlowContext validate(TokenRequest request) {
        if (request.refreshToken() == null || request.refreshToken().isBlank()) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "refresh_token jest wymagany");
        }
        Client client = clientAuthenticator.authenticate(request.clientId(), request.clientSecret());
        if (!client.supportsGrantType(GrantType.REFRESH_TOKEN)) {
            throw new OAuthException(OAuthErrorCode.UNAUTHORIZED_CLIENT, "Klient nie ma refresh_token grant");
        }

        String tokenHash = Hashes.hmacSha256Hex(tokenPepper, request.refreshToken());
        // SELECT ... FOR UPDATE (plan.md §6.4) — blokada trzyma się do końca transakcji z @Transactional na issueTokens().
        RefreshToken stored = refreshTokenRepository.findByTokenHashForUpdate(tokenHash)
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_GRANT, "Nieznany refresh_token"));

        if (!stored.clientId().equals(client.clientId())) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Token wydany dla innego klienta");
        }

        Instant now = clock.instant();
        if (stored.revoked()) {
            // Reuse detection TYLKO dla tokena, który miał następcę. Token unieważniony przez
            // wylogowanie albo admina to normalne zachowanie klienta (zaległa karta ponawia
            // żądanie), a nie kradzież — wcześniej każdy taki przypadek emitował fałszywy alarm
            // ReuseDetected i nadpisywał uczciwy revoked_reason.
            if (stored.revokedReason() == null || stored.revokedReason() == RevocationReason.ROTATED) {
                handleReuse(client, stored, now);
            }
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Nieznany refresh_token");
        }
        if (stored.isExpired(now)) {
            throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "refresh_token wygasł");
        }
        Set<String> requestedScope = (request.scope() == null || request.scope().isBlank())
                ? stored.scope()
                : Scopes.parse(request.scope());
        if (!stored.scope().containsAll(requestedScope)) {
            throw new OAuthException(OAuthErrorCode.INVALID_SCOPE, "Nie można rozszerzyć scope przy odświeżaniu tokena");
        }

        return new RefreshTokenFlowContext(client, stored, requestedScope);
    }

    /** Zawsze kończy się wyjątkiem — metoda istnieje osobno wyłącznie dla czytelności. */
    private void handleReuse(Client client, RefreshToken stored, Instant now) {
        refreshTokenRepository.revokeFamily(stored.familyId(), RevocationReason.REUSE_DETECTED);
        eventPublisher.publish(new AuthEvent.ReuseDetected(client.clientId(),
                stored.userId() != null ? stored.userId().toString() : null, stored.familyId(), now));
        // Ta sama odpowiedź co dla "nieznany token" — nie zdradzamy atakującemu, że wykryliśmy reuse.
        throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Nieznany refresh_token");
    }

    @Override
    protected User authenticate(RefreshTokenFlowContext context) {
        return userRepository.findById(context.currentToken().userId())
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.SERVER_ERROR, "Użytkownik z refresh tokena nie istnieje"));
    }

    @Override
    protected void authorize(User user, RefreshTokenFlowContext context) {
        // scope zwalidowany już w validate() względem oryginalnego przyznanego zakresu
    }

    @Override
    protected TokenResponse buildTokens(User user, RefreshTokenFlowContext context) {
        SignedJwt accessToken = accessTokenIssuer.issue(user.id().toString(), context.client().clientId(),
                context.scope());
        // Rotacja na ZAPISANYM zakresie, nie na zawężonym z żądania: RFC 6749 §6 zabrania
        // wyłącznie rozszerzania. Zawężanie samego refresh tokena oznaczało, że jednorazowe
        // żądanie o mniejszy scope trwale okrajało grant na resztę 30-dniowego życia rodziny.
        IssuedRefreshToken rotated = refreshTokenIssuer.rotate(context.currentToken(),
                context.currentToken().scope());

        eventPublisher.publish(new AuthEvent.TokenIssued(context.client().clientId(), user.id().toString(),
                accessToken.jwtId(), "refresh_token", clock.instant()));

        return new TokenResponse(accessToken.compact(),
                accessToken.expiresInSeconds(),
                rotated.rawValue(), context.scope(), user.id(), context.client().clientId(),
                null, context.currentToken().authTime());
    }
}
