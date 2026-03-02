package com.oauthserver.app.config;

import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.ClientRepository;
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
}
