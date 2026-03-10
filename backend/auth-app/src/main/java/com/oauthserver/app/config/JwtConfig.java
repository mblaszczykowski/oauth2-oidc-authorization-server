package com.oauthserver.app.config;

import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.port.SigningKeyRepository;
import com.oauthserver.jwt.AesGcmKeyEncryptionService;
import com.oauthserver.jwt.DPoPProofValidator;
import com.oauthserver.jwt.JwksService;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.jwt.KeyEncryptionService;
import com.oauthserver.jwt.KeyRotationService;
import com.oauthserver.jwt.SigningKeyFactory;
import com.oauthserver.jwt.SigningKeyResolver;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;
import java.util.Base64;

@Configuration
public class JwtConfig {

    @Bean
    public KeyEncryptionService keyEncryptionService(OAuthProperties properties) {
        return new AesGcmKeyEncryptionService(Base64.getDecoder().decode(properties.signingKeyEncryptionSecret()));
    }

    @Bean
    public SigningKeyFactory signingKeyFactory(KeyEncryptionService keyEncryptionService, Clock clock) {
        return new SigningKeyFactory(keyEncryptionService, clock);
    }

    @Bean
    public SigningKeyResolver signingKeyResolver(SigningKeyRepository repository,
                                                  KeyEncryptionService keyEncryptionService, Clock clock) {
        return new SigningKeyResolver(repository, keyEncryptionService, clock);
    }

    @Bean
    public DPoPProofValidator dpopProofValidator(Clock clock) {
        return new DPoPProofValidator(clock);
    }

    @Bean
    public JwtVerifier jwtVerifier(SigningKeyRepository repository, Clock clock) {
        return new JwtVerifier(repository, clock);
    }

    @Bean
    public JwksService jwksService(SigningKeyRepository repository, Clock clock) {
        return new JwksService(repository, clock);
    }

    @Bean
    public KeyRotationService keyRotationService(SigningKeyRepository repository, SigningKeyFactory factory,
                                                  AuthEventPublisher eventPublisher, Clock clock, OAuthProperties properties) {
        return new KeyRotationService(repository, factory, eventPublisher, clock, properties.keyRotationOverlapWindow());
    }
}
