package com.oauthserver.app.config;

import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.port.AuthorizationSessionStore;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.ConsentRepository;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.SecretVerifier;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.flows.AccessTokenIssuer;
import com.oauthserver.flows.AuthorizationCodeFlow;
import com.oauthserver.core.port.PushedAuthorizationRequestStore;
import com.oauthserver.flows.ClientAuthenticator;
import com.oauthserver.flows.authorize.PushedAuthorizationRequestService;
import com.oauthserver.flows.ClientCredentialsFlow;
import com.oauthserver.flows.DefaultTokenGrantStrategyFactory;
import com.oauthserver.flows.DeviceCodeFlow;
import com.oauthserver.flows.RefreshTokenFlow;
import com.oauthserver.flows.RefreshTokenIssuer;
import com.oauthserver.flows.TokenGrantStrategy;
import com.oauthserver.flows.TokenGrantStrategyFactory;
import com.oauthserver.flows.UserAuthenticator;
import com.oauthserver.flows.authorize.AuthorizationCodeIssuer;
import com.oauthserver.flows.authorize.AuthorizationRequestService;
import com.oauthserver.flows.device.DeviceAuthorizationService;
import com.oauthserver.flows.device.DeviceVerificationService;
import com.oauthserver.jwt.SigningKeyResolver;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;
import java.util.List;

/** Assembles the flows (Strategy) from shared helpers (AccessTokenIssuer/RefreshTokenIssuer) and
 *  registers them in {@link DefaultTokenGrantStrategyFactory} (Factory) — the only place where
 *  auth-flows "knows" Spring exists, by virtue of being constructed here as beans. */
@Configuration
public class FlowsConfig {

    @Bean
    public ClientAuthenticator clientAuthenticator(ClientRepository clientRepository, SecretVerifier secretVerifier) {
        return new ClientAuthenticator(clientRepository, secretVerifier);
    }

    /** Shared by every screen that signs a user in — currently {@code /device}, and
     *  {@code AuthorizationRequestService} once its own copy is folded into this one. */
    @Bean
    public UserAuthenticator userAuthenticator(UserRepository userRepository, SecretVerifier secretVerifier,
                                                LoginAttemptStore loginAttemptStore,
                                                AuthEventPublisher eventPublisher, Clock clock) {
        return new UserAuthenticator(userRepository, secretVerifier, loginAttemptStore, eventPublisher, clock);
    }

    @Bean
    public PushedAuthorizationRequestService pushedAuthorizationRequestService(
            ClientAuthenticator clientAuthenticator, PushedAuthorizationRequestStore store,
            Clock clock, OAuthProperties properties) {
        return new PushedAuthorizationRequestService(clientAuthenticator, store, clock, properties.parRequestTtl());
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

    /** RFC 8628 §3.1–3.2 — the device-side half, and the back-channel counterpart to
     *  {@link PushedAuthorizationRequestService}: the client is authenticated before anything
     *  reaches the user's browser. */
    @Bean
    public DeviceAuthorizationService deviceAuthorizationService(ClientAuthenticator clientAuthenticator,
                                                                  DeviceAuthorizationStore store,
                                                                  OAuthProperties properties, Clock clock) {
        return new DeviceAuthorizationService(clientAuthenticator, store, properties.issuer(),
                properties.deviceCodeTtl(), properties.devicePollingInterval(), clock);
    }

    /** RFC 8628 §3.3 — the user-side half; the device flow's {@link AuthorizationRequestService}. */
    @Bean
    public DeviceVerificationService deviceVerificationService(DeviceAuthorizationStore store,
                                                                ClientRepository clientRepository,
                                                                UserAuthenticator userAuthenticator, Clock clock) {
        return new DeviceVerificationService(store, clientRepository, userAuthenticator, clock);
    }

    @Bean
    public DeviceCodeFlow deviceCodeFlow(ClientAuthenticator clientAuthenticator, DeviceAuthorizationStore store,
                                          UserRepository userRepository, AccessTokenIssuer accessTokenIssuer,
                                          RefreshTokenIssuer refreshTokenIssuer, AuthEventPublisher eventPublisher,
                                          Clock clock) {
        return new DeviceCodeFlow(clientAuthenticator, store, userRepository, accessTokenIssuer,
                refreshTokenIssuer, eventPublisher, clock);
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

    /** The /authorize-side counterpart to TokenGrantStrategyFactory — see ADR-0006. */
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
