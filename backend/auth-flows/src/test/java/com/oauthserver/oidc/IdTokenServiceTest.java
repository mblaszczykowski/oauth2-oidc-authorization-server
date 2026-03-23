package com.oauthserver.oidc;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.User;
import com.oauthserver.jwt.AesGcmKeyEncryptionService;
import com.oauthserver.jwt.InMemorySigningKeyRepository;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.jwt.KeyEncryptionService;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.jwt.SigningKeyFactory;
import com.oauthserver.jwt.SigningKeyResolver;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class IdTokenServiceTest {

  @Test
  void includesEmailClaimsOnlyWhenEmailScopeGranted() {
    Clock clock = Clock.fixed(Instant.parse("2026-08-23T12:00:00Z"), ZoneOffset.UTC);
    Map<String, SigningKey> keys = new LinkedHashMap<>();
    InMemorySigningKeyRepository repository = new InMemorySigningKeyRepository();
    byte[] kek = new byte[32];
    new SecureRandom().nextBytes(kek);
    KeyEncryptionService encryption = new AesGcmKeyEncryptionService(kek);
    repository.save(new SigningKeyFactory(encryption, clock).generate(SigningAlgorithm.RS256));

    IdTokenService idTokenService =
        new IdTokenService(
            new SigningKeyResolver(repository, encryption),
            "https://auth.test",
            Duration.ofMinutes(10),
            clock);
    User user =
        new User(
            UUID.randomUUID(), "alice", "alice@example.com", "hash", true, Instant.now(), Set.of());

    SignedJwt withEmail =
        idTokenService.issue(
            user,
            "demo-client",
            "nonce-abc",
            clock.instant().minus(1, ChronoUnit.MINUTES),
            Set.of("openid", "email"));
    SignedJwt withoutEmail =
        idTokenService.issue(
            user,
            "demo-client",
            "nonce-abc",
            clock.instant().minus(1, ChronoUnit.MINUTES),
            Set.of("openid"));

    JwtVerifier verifier = new JwtVerifier(repository, clock);
    JWTClaimsSet claimsWithEmail =
        verifier.verify(
            withEmail.compact(),
            "https://auth.test",
            "demo-client",
            com.oauthserver.jwt.JwtType.ID_TOKEN);
    JWTClaimsSet claimsWithoutEmail =
        verifier.verify(
            withoutEmail.compact(),
            "https://auth.test",
            "demo-client",
            com.oauthserver.jwt.JwtType.ID_TOKEN);

    assertThat(claimsWithEmail.getClaim("email")).isEqualTo("alice@example.com");
    assertThat(claimsWithEmail.getClaim("nonce")).isEqualTo("nonce-abc");
    assertThat(claimsWithoutEmail.getClaim("email")).isNull();
  }
}
