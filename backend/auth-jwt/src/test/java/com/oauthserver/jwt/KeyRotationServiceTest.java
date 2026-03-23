package com.oauthserver.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class KeyRotationServiceTest {

  private InMemorySigningKeyRepository repository;
  private RecordingAuthEventPublisher eventPublisher;
  private Clock fixedClock;
  private KeyRotationService service;

  @BeforeEach
  void setUp() {
    repository = new InMemorySigningKeyRepository();
    byte[] kek = new byte[32];
    new SecureRandom().nextBytes(kek);
    KeyEncryptionService encryptionService = new AesGcmKeyEncryptionService(kek);
    fixedClock = Clock.fixed(Instant.parse("2026-08-23T10:00:00Z"), ZoneOffset.UTC);
    SigningKeyFactory factory = new SigningKeyFactory(encryptionService, fixedClock);
    eventPublisher = new RecordingAuthEventPublisher();
    service =
        new KeyRotationService(
            repository, factory, eventPublisher, fixedClock, Duration.ofHours(24));
  }

  @Test
  void retiresAKeyPastItsOverlapWindowAndPublishesKeyRetired() {
    SigningKey key = service.rotate(SigningAlgorithm.RS256);
    repository.updateStatus(
        key.kid(), SigningKeyStatus.RETIRING, fixedClock.instant().minus(Duration.ofMinutes(1)));
    eventPublisher.published.clear();

    service.retireExpiredKeys();

    assertThat(repository.findByKid(key.kid()))
        .get()
        .extracting(SigningKey::status)
        .isEqualTo(SigningKeyStatus.RETIRED);
    assertThat(eventPublisher.published)
        .singleElement()
        .isInstanceOfSatisfying(
            AuthEvent.KeyRetired.class, e -> assertThat(e.kid()).isEqualTo(key.kid()));
  }

  @Test
  void doesNotRetireARetiringKeyStillWithinItsOverlapWindow() {
    SigningKey key = service.rotate(SigningAlgorithm.RS256);
    repository.updateStatus(
        key.kid(), SigningKeyStatus.RETIRING, fixedClock.instant().plus(Duration.ofHours(1)));
    eventPublisher.published.clear();

    service.retireExpiredKeys();

    assertThat(repository.findByKid(key.kid()))
        .get()
        .extracting(SigningKey::status)
        .isEqualTo(SigningKeyStatus.RETIRING);
    assertThat(eventPublisher.published).isEmpty();
  }

  @Test
  void doesNotTouchAnActiveKey() {
    SigningKey key = service.rotate(SigningAlgorithm.RS256);
    eventPublisher.published.clear();

    service.retireExpiredKeys();

    assertThat(repository.findByKid(key.kid()))
        .get()
        .extracting(SigningKey::status)
        .isEqualTo(SigningKeyStatus.ACTIVE);
    assertThat(eventPublisher.published).isEmpty();
  }
}
