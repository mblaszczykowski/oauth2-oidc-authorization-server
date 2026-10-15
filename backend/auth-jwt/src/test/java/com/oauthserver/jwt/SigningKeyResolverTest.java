package com.oauthserver.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import com.oauthserver.core.model.SigningAlgorithm;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class SigningKeyResolverTest {
  @Test
  void aSecondInstanceObservesRotationWithoutReceivingTheLocalEvent() {
    MutableClock clock = new MutableClock();
    var repository = new InMemorySigningKeyRepository();
    var encryption = new AesGcmKeyEncryptionService(new byte[32]);
    var factory = new SigningKeyFactory(encryption, clock);
    var first = factory.generate(SigningAlgorithm.RS256);
    repository.save(first);
    var instanceA = new SigningKeyResolver(repository, encryption, clock);
    var instanceB = new SigningKeyResolver(repository, encryption, clock);
    assertThat(instanceA.resolveActiveSigningKey().kid()).isEqualTo(first.kid());
    assertThat(instanceB.resolveActiveSigningKey().kid()).isEqualTo(first.kid());

    var second = factory.generate(SigningAlgorithm.RS256);
    repository.rotateTo(second, clock.instant().plus(Duration.ofDays(1)));
    instanceA.invalidate();
    assertThat(instanceA.resolveActiveSigningKey().kid()).isEqualTo(second.kid());
    clock.now = clock.now.plus(SigningKeyResolver.ACTIVE_KEY_CACHE_TTL);
    assertThat(instanceB.resolveActiveSigningKey().kid()).isEqualTo(second.kid());
  }

  @Test
  void invalidationCannotBeOverwrittenByAnEarlierConcurrentLookup() throws Exception {
    MutableClock clock = new MutableClock();
    var repository = org.mockito.Mockito.spy(new InMemorySigningKeyRepository());
    var encryption = new AesGcmKeyEncryptionService(new byte[32]);
    var factory = new SigningKeyFactory(encryption, clock);
    repository.save(factory.generate(SigningAlgorithm.RS256));
    var resolver = new SigningKeyResolver(repository, encryption, clock);
    var loaded = new java.util.concurrent.CountDownLatch(1);
    var release = new java.util.concurrent.CountDownLatch(1);
    var firstLookup = new java.util.concurrent.atomic.AtomicBoolean(true);
    org.mockito.Mockito.doAnswer(
            invocation -> {
              Object snapshot = invocation.callRealMethod();
              if (firstLookup.getAndSet(false)) {
                loaded.countDown();
                if (!release.await(5, java.util.concurrent.TimeUnit.SECONDS)) {
                  throw new IllegalStateException("Lookup was not released");
                }
              }
              return snapshot;
            })
        .when(repository)
        .findActiveSigningKey();

    try (var executor = java.util.concurrent.Executors.newFixedThreadPool(2)) {
      var lookup = executor.submit(resolver::resolveActiveSigningKey);
      assertThat(loaded.await(5, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
      var replacement = factory.generate(SigningAlgorithm.RS256);
      repository.rotateTo(replacement, clock.instant().plusSeconds(60));
      var invalidating = new java.util.concurrent.CountDownLatch(1);
      var invalidation =
          executor.submit(
              () -> {
                invalidating.countDown();
                resolver.invalidate();
              });
      assertThat(invalidating.await(5, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
      try {
        invalidation.get(100, java.util.concurrent.TimeUnit.MILLISECONDS);
      } catch (java.util.concurrent.TimeoutException expected) {
        // Invalidation must wait for the in-flight cache population to finish.
      } finally {
        release.countDown();
      }
      lookup.get(5, java.util.concurrent.TimeUnit.SECONDS);
      invalidation.get(5, java.util.concurrent.TimeUnit.SECONDS);
      assertThat(resolver.resolveActiveSigningKey().kid()).isEqualTo(replacement.kid());
    }
  }

  static final class MutableClock extends Clock {
    Instant now = Instant.parse("2026-08-23T10:00:00Z");

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
