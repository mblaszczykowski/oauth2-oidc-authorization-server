package com.oauthserver.app.config;

import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.ConsentRepository;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.SecretVerifier;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.flows.AccessTokenIssuer;
import com.oauthserver.flows.AuthorizationCodeFlow;
import com.oauthserver.flows.ClientAuthenticator;
import com.oauthserver.flows.ClientCredentialsFlow;
import com.oauthserver.flows.DefaultTokenGrantStrategyFactory;
import com.oauthserver.flows.RefreshTokenFlow;
import com.oauthserver.flows.RefreshTokenIssuer;
import com.oauthserver.flows.TokenGrantStrategy;
import com.oauthserver.flows.TokenGrantStrategyFactory;
import com.oauthserver.flows.authorize.AuthorizationCodeIssuer;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.jwt.SigningKeyResolver;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;
import java.util.List;

/** Składa flow'y (Strategy) ze wspólnych helperów (AccessTokenIssuer/RefreshTokenIssuer) i
 *  rejestruje je w {@link DefaultTokenGrantStrategyFactory} (Factory) — jedyne miejsce, gdzie
 *  auth-flows "wie", że istnieje Spring (przez to, że tu je konstruujemy jako beany). */
@Configuration
public class FlowsConfig {

    @Bean
    public ClientAuthenticator clientAuthenticator(ClientRepository clientRepository, SecretVerifier secretVerifier) {
        return new ClientAuthenticator(clientRepository, secretVerifier);
    }

    @Bean
    public AccessTokenIssuer accessTokenIssuer(SigningKeyResolver signingKeyResolver, OAuthProperties properties, Clock clock) {
        return new AccessTokenIssuer(signingKeyResolver, properties.issuer(), properties.accessTokenTtl(), clock);
    }

    @Bean
    public RefreshTokenIssuer refreshTokenIssuer(RefreshTokenRepository repository, OAuthProperties properties, Clock clock) {
        return new RefreshTokenIssuer(repository, properties.refreshTokenPepper(),
                properties.refreshTokenIdleTtl(), properties.refreshTokenAbsoluteTtl(), clock);
    }

    @Bean
    public AuthorizationCodeFlow authorizationCodeFlow(ClientAuthenticator clientAuthenticator,
                                                         AuthorizationCodeRepository codeRepository, UserRepository userRepository,
                                                         AccessTokenIssuer accessTokenIssuer, RefreshTokenIssuer refreshTokenIssuer,
                                                         AuthEventPublisher eventPublisher, Clock clock) {
        return new AuthorizationCodeFlow(clientAuthenticator, codeRepository, userRepository,
                accessTokenIssuer, refreshTokenIssuer, eventPublisher, clock);
    }

    @Bean
    public ClientCredentialsFlow clientCredentialsFlow(ClientAuthenticator clientAuthenticator,
                                                         AccessTokenIssuer accessTokenIssuer,
                                                         AuthEventPublisher eventPublisher, Clock clock) {
        return new ClientCredentialsFlow(clientAuthenticator, accessTokenIssuer, eventPublisher, clock);
    }

    @Bean
    public RefreshTokenFlow refreshTokenFlow(ClientAuthenticator clientAuthenticator,
                                              RefreshTokenRepository refreshTokenRepository, UserRepository userRepository,
                                              AccessTokenIssuer accessTokenIssuer, RefreshTokenIssuer refreshTokenIssuer,
                                              AuthEventPublisher eventPublisher, OAuthProperties properties, Clock clock) {
        return new RefreshTokenFlow(clientAuthenticator, refreshTokenRepository, userRepository,
                accessTokenIssuer, refreshTokenIssuer, eventPublisher, properties.refreshTokenPepper(), clock);
    }

    @Bean
    public TokenGrantStrategyFactory tokenGrantStrategyFactory(List<TokenGrantStrategy> strategies) {
        return new DefaultTokenGrantStrategyFactory(strategies);
    }

    @Bean
    public AuthorizationCodeIssuer authorizationCodeIssuer(AuthorizationCodeRepository codeRepository,
                                                            OAuthProperties properties, Clock clock) {
        return new AuthorizationCodeIssuer(codeRepository, properties.authorizationCodeTtl(), clock);
    }

    /** Strona /authorize odpowiednika TokenGrantStrategyFactory — patrz ADR-0006. */
    @Bean
    public AuthorizationRequestService authorizationRequestService(
            AuthorizationSessionStore sessionStore, ClientRepository clientRepository,
            ConsentRepository consentRepository, UserRepository userRepository,
            SecretVerifier secretVerifier, LoginAttemptStore loginAttemptStore,
            AuthorizationCodeIssuer codeIssuer, AuthEventPublisher eventPublisher,
            OAuthProperties properties, Clock clock) {
        return new AuthorizationRequestService(sessionStore, clientRepository, consentRepository,
                userRepository, secretVerifier, loginAttemptStore, codeIssuer, eventPublisher,
                properties.authorizationSessionTtl(), properties.consentTtl(), clock);
    }
}
