package com.oauthserver.jwt;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtSignAndVerifyTest {

    private InMemorySigningKeyRepository repository;
    private KeyEncryptionService encryptionService;
    private SigningKeyFactory factory;
    private Clock fixedClock;

    @BeforeEach
    void setUp() {
        repository = new InMemorySigningKeyRepository();
        byte[] kek = new byte[32];
        new SecureRandom().nextBytes(kek);
        encryptionService = new AesGcmKeyEncryptionService(kek);
        fixedClock = Clock.fixed(Instant.parse("2026-08-23T10:00:00Z"), ZoneOffset.UTC);
        factory = new SigningKeyFactory(encryptionService, fixedClock);
    }

    @ParameterizedTest
    @EnumSource(SigningAlgorithm.class)
    void signedTokenVerifiesSuccessfully(SigningAlgorithm algorithm) {
        SigningKey key = factory.generate(algorithm);
        repository.save(key);
        SigningKeyMaterial material = new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey();

        SignedJwt jwt = JwtBuilder.create()
                .issuer("https://auth.example.com")
                .subject("user-123")
                .audience("demo-client")
                .claim("scope", "openid profile")
                .expiresIn(Duration.ofMinutes(10))
                .clock(fixedClock)
                .signWith(material)
                .build();

        JwtVerifier verifier = new JwtVerifier(repository, fixedClock);
        JWTClaimsSet claims = verifier.verify(jwt.compact(), "https://auth.example.com", "demo-client");

        assertThat(claims.getSubject()).isEqualTo("user-123");
        assertThat(claims.getClaim("scope")).isEqualTo("openid profile");
        assertThat(jwt.jwtId()).isNotBlank();
    }

    @Test
    void expiredTokenFailsVerification() {
        SigningKey key = factory.generate(SigningAlgorithm.RS256);
        repository.save(key);
        SigningKeyMaterial material = new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey();

        SignedJwt jwt = JwtBuilder.create()
                .issuer("https://auth.example.com")
                .subject("user-123")
                .audience("demo-client")
                .expiresIn(Duration.ofSeconds(1))
                .clock(fixedClock)
                .signWith(material)
                .build();

        Clock later = Clock.offset(fixedClock, Duration.ofMinutes(5));
        JwtVerifier verifier = new JwtVerifier(repository, later);

        assertThatThrownBy(() -> verifier.verify(jwt.compact(), "https://auth.example.com", "demo-client"))
                .isInstanceOf(JwtVerificationException.class)
                .hasMessageContaining("wygasł");
    }

    @Test
    void wrongAudienceFailsVerification() {
        SigningKey key = factory.generate(SigningAlgorithm.ES256);
        repository.save(key);
        SigningKeyMaterial material = new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey();

        SignedJwt jwt = JwtBuilder.create()
                .issuer("https://auth.example.com")
                .subject("user-123")
                .audience("demo-client")
                .expiresIn(Duration.ofMinutes(10))
                .clock(fixedClock)
                .signWith(material)
                .build();

        JwtVerifier verifier = new JwtVerifier(repository, fixedClock);

        assertThatThrownBy(() -> verifier.verify(jwt.compact(), "https://auth.example.com", "someone-else"))
                .isInstanceOf(JwtVerificationException.class)
                .hasMessageContaining("audience");
    }

    @Test
    void tokenSignedByRetiringKeyStillVerifiesDuringOverlapWindow() {
        AuthEventPublisherStub events = new AuthEventPublisherStub();
        KeyRotationService rotation = new KeyRotationService(repository, factory, events, fixedClock, Duration.ofHours(24));

        SigningKey firstKey = rotation.rotate(SigningAlgorithm.RS256);
        SigningKeyMaterial firstMaterial = new SigningKeyResolver(repository, encryptionService).resolveByKid(firstKey.kid());

        SignedJwt jwtFromFirstKey = JwtBuilder.create()
                .issuer("https://auth.example.com")
                .subject("user-123")
                .audience("demo-client")
                .expiresIn(Duration.ofMinutes(10))
                .clock(fixedClock)
                .signWith(firstMaterial)
                .build();

        // Rotacja: pierwszy klucz przechodzi ACTIVE -> RETIRING, drugi staje się ACTIVE.
        rotation.rotate(SigningAlgorithm.RS256);

        JwtVerifier verifier = new JwtVerifier(repository, fixedClock);
        JWTClaimsSet claims = verifier.verify(jwtFromFirstKey.compact(), "https://auth.example.com", "demo-client");
        assertThat(claims.getSubject()).isEqualTo("user-123");
        assertThat(repository.findByKid(firstKey.kid())).get()
                .extracting(SigningKey::status)
                .isEqualTo(com.oauthserver.core.model.SigningKeyStatus.RETIRING);
    }

    private static final class AuthEventPublisherStub implements com.oauthserver.core.event.AuthEventPublisher {
        @Override
        public void publish(com.oauthserver.core.event.AuthEvent event) {
            // no-op w testach
        }
    }
}
