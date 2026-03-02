package com.oauthserver.oidc;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.SigningKeyRepository;
import com.oauthserver.jwt.AesGcmKeyEncryptionService;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.jwt.KeyEncryptionService;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.jwt.SigningKeyFactory;
import com.oauthserver.jwt.SigningKeyResolver;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class IdTokenServiceTest {

    @Test
    void includesEmailClaimsOnlyWhenEmailScopeGranted() {
        Clock clock = Clock.fixed(Instant.parse("2026-08-23T12:00:00Z"), ZoneOffset.UTC);
        Map<String, SigningKey> keys = new LinkedHashMap<>();
        SigningKeyRepository repository = new SigningKeyRepository() {
            @Override
            public SigningKey save(SigningKey key) {
                keys.put(key.kid(), key);
                return key;
            }

            @Override
            public Optional<SigningKey> findByKid(String kid) {
                return Optional.ofNullable(keys.get(kid));
            }

            @Override
            public Optional<SigningKey> findActiveSigningKey() {
                return keys.values().stream().filter(SigningKey::isValidForSigning).findFirst();
            }

            @Override
            public List<SigningKey> findAllValidForVerification() {
                return keys.values().stream().filter(SigningKey::isValidForVerification).toList();
            }

            @Override
            public void updateStatus(String kid, SigningKeyStatus status, Instant activeUntil) {
                // nieużywane w tym teście
            }
        };
        byte[] kek = new byte[32];
        new SecureRandom().nextBytes(kek);
        KeyEncryptionService encryption = new AesGcmKeyEncryptionService(kek);
        repository.save(new SigningKeyFactory(encryption, clock).generate(SigningAlgorithm.RS256));

        IdTokenService idTokenService = new IdTokenService(
                new SigningKeyResolver(repository, encryption), "https://auth.test", Duration.ofMinutes(10), clock);
        User user = new User(UUID.randomUUID(), "alice", "alice@example.com", "hash", true, Instant.now());

        SignedJwt withEmail = idTokenService.issue(user, "demo-client", "nonce-abc", clock.instant().minus(1, ChronoUnit.MINUTES), Set.of("openid", "email"));
        SignedJwt withoutEmail = idTokenService.issue(user, "demo-client", "nonce-abc", clock.instant().minus(1, ChronoUnit.MINUTES), Set.of("openid"));

        JwtVerifier verifier = new JwtVerifier(repository, clock);
        JWTClaimsSet claimsWithEmail = verifier.verify(withEmail.compact(), "https://auth.test", "demo-client", com.oauthserver.jwt.JwtType.ID_TOKEN);
        JWTClaimsSet claimsWithoutEmail = verifier.verify(withoutEmail.compact(), "https://auth.test", "demo-client", com.oauthserver.jwt.JwtType.ID_TOKEN);

        assertThat(claimsWithEmail.getClaim("email")).isEqualTo("alice@example.com");
        assertThat(claimsWithEmail.getClaim("nonce")).isEqualTo("nonce-abc");
        assertThat(claimsWithoutEmail.getClaim("email")).isNull();
    }
}
