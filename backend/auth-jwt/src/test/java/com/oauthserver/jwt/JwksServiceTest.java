package com.oauthserver.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class JwksServiceTest {

  private static final Clock CLOCK =
      Clock.fixed(Instant.parse("2026-08-23T10:00:00Z"), ZoneOffset.UTC);

  private InMemorySigningKeyRepository repository;
  private SigningKeyFactory factory;

  @BeforeEach
  void setUp() {
    repository = new InMemorySigningKeyRepository();
    byte[] kek = new byte[32];
    new SecureRandom().nextBytes(kek);
    factory =
        new SigningKeyFactory(
            new AesGcmKeyEncryptionService(kek),
            Clock.fixed(Instant.parse("2026-08-23T10:00:00Z"), ZoneOffset.UTC));
  }

  @Test
  void neverExposesPrivateKeyMaterial() {
    repository.save(factory.generate(SigningAlgorithm.RS256));

    @SuppressWarnings("unchecked")
    var keys =
        (java.util.List<java.util.Map<String, Object>>)
            new JwksService(repository, CLOCK).currentJwkSet().get("keys");

    assertThat(keys)
        .singleElement()
        .satisfies(
            jwk -> {
              assertThat(jwk).containsKeys("kty", "n", "e", "kid");
              assertThat(jwk.keySet())
                  .as("no private RSA parameter may ever leave via JWKS")
                  .doesNotContain("d", "p", "q", "dp", "dq", "qi");
            });
  }

  @Test
  void publishesActiveAndRetiringKeysButNotRetiredOnes() {
    SigningKey active = factory.generate(SigningAlgorithm.RS256);
    repository.save(active);
    SigningKey retiring = factory.generate(SigningAlgorithm.RS256);
    repository.save(retiring);
    repository.updateStatus(
        retiring.kid(), SigningKeyStatus.RETIRING, Instant.parse("2026-08-24T10:00:00Z"));

    JwksService service = new JwksService(repository, CLOCK);
    assertThat(service.currentJwkSet().get("keys").toString())
        .contains(active.kid())
        .contains(retiring.kid());

    repository.updateStatus(
        retiring.kid(), SigningKeyStatus.RETIRED, Instant.parse("2026-08-24T10:00:00Z"));
    service.invalidate();
    assertThat(service.currentJwkSet().get("keys").toString())
        .contains(active.kid())
        .doesNotContain(retiring.kid());
  }

  @Test
  void tagsEveryKeyForSignatureUse() {
    repository.save(factory.generate(SigningAlgorithm.RS256));

    @SuppressWarnings("unchecked")
    var keys =
        (java.util.List<java.util.Map<String, Object>>)
            new JwksService(repository, CLOCK).currentJwkSet().get("keys");
    assertThat(keys).singleElement().extracting(jwk -> jwk.get("use")).isEqualTo("sig");
  }

  @Test
  void jwksDropsARetiringKeyAtItsDeadlineWithoutAScheduler() {
    var clock = new SigningKeyResolverTest.MutableClock();
    SigningKey key = factory.generate(SigningAlgorithm.RS256);
    repository.save(key);
    repository.updateStatus(key.kid(), SigningKeyStatus.RETIRING, clock.instant().plusSeconds(2));
    JwksService service = new JwksService(repository, clock);
    assertThat(service.currentJwkSet().get("keys").toString()).contains(key.kid());
    clock.now = clock.now.plusSeconds(2);
    assertThat(service.currentJwkSet().get("keys").toString()).doesNotContain(key.kid());
  }

  @Test
  void publishesAnotherInstancesNewKeyWithoutReceivingAnInvalidationEvent() {
    var first = factory.generate(SigningAlgorithm.RS256);
    repository.save(first);
    JwksService service = new JwksService(repository, CLOCK);
    assertThat(service.currentJwkSet().get("keys").toString()).contains(first.kid());
    var second = factory.generate(SigningAlgorithm.RS256);
    repository.rotateTo(second, CLOCK.instant().plusSeconds(60));
    assertThat(service.currentJwkSet().get("keys").toString())
        .contains(first.kid())
        .contains(second.kid());
  }
}
