package com.oauthserver.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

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

  @Test
  void signedTokenVerifiesSuccessfully() {
    SigningKey key = factory.generate(SigningAlgorithm.RS256);
    repository.save(key);
    SigningKeyMaterial material =
        new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey();

    SignedJwt jwt =
        JwtBuilder.create()
            .issuer("https://auth.example.com")
            .subject("user-123")
            .audience("demo-client")
            .claim("scope", "openid profile")
            .expiresIn(Duration.ofMinutes(10))
            .clock(fixedClock)
            .signWith(material)
            .build();

    JwtVerifier verifier = new JwtVerifier(repository, fixedClock);
    JWTClaimsSet claims =
        verifier.verify(jwt.compact(), "https://auth.example.com", "demo-client", null);

    assertThat(claims.getSubject()).isEqualTo("user-123");
    assertThat(claims.getClaim("scope")).isEqualTo("openid profile");
    assertThat(jwt.jwtId()).isNotBlank();
  }

  @Test
  void expiredTokenFailsVerification() {
    SigningKey key = factory.generate(SigningAlgorithm.RS256);
    repository.save(key);
    SigningKeyMaterial material =
        new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey();

    SignedJwt jwt =
        JwtBuilder.create()
            .issuer("https://auth.example.com")
            .subject("user-123")
            .audience("demo-client")
            .expiresIn(Duration.ofSeconds(1))
            .clock(fixedClock)
            .signWith(material)
            .build();

    Clock later = Clock.offset(fixedClock, Duration.ofMinutes(5));
    JwtVerifier verifier = new JwtVerifier(repository, later);

    assertThatThrownBy(
            () -> verifier.verify(jwt.compact(), "https://auth.example.com", "demo-client", null))
        .isInstanceOf(JwtVerificationException.class)
        .hasMessageContaining("expired");
  }

  @Test
  void wrongAudienceFailsVerification() {
    SigningKey key = factory.generate(SigningAlgorithm.RS256);
    repository.save(key);
    SigningKeyMaterial material =
        new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey();

    SignedJwt jwt =
        JwtBuilder.create()
            .issuer("https://auth.example.com")
            .subject("user-123")
            .audience("demo-client")
            .expiresIn(Duration.ofMinutes(10))
            .clock(fixedClock)
            .signWith(material)
            .build();

    JwtVerifier verifier = new JwtVerifier(repository, fixedClock);

    assertThatThrownBy(
            () -> verifier.verify(jwt.compact(), "https://auth.example.com", "someone-else", null))
        .isInstanceOf(JwtVerificationException.class)
        .hasMessageContaining("audience");
  }

  @Test
  void tokenSignedByRetiringKeyStillVerifiesDuringOverlapWindow() {
    AuthEventPublisherStub events = new AuthEventPublisherStub();
    KeyRotationService rotation =
        new KeyRotationService(repository, factory, events, fixedClock, Duration.ofHours(24));

    SigningKey firstKey = rotation.rotate(SigningAlgorithm.RS256);
    SigningKeyMaterial firstMaterial =
        new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey();

    SignedJwt jwtFromFirstKey =
        JwtBuilder.create()
            .issuer("https://auth.example.com")
            .subject("user-123")
            .audience("demo-client")
            .expiresIn(Duration.ofMinutes(10))
            .clock(fixedClock)
            .signWith(firstMaterial)
            .build();

    rotation.rotate(SigningAlgorithm.RS256);

    JwtVerifier verifier = new JwtVerifier(repository, fixedClock);
    JWTClaimsSet claims =
        verifier.verify(jwtFromFirstKey.compact(), "https://auth.example.com", "demo-client", null);
    assertThat(claims.getSubject()).isEqualTo("user-123");
    assertThat(repository.findByKid(firstKey.kid()))
        .get()
        .extracting(SigningKey::status)
        .isEqualTo(com.oauthserver.core.model.SigningKeyStatus.RETIRING);
  }

  private static final class AuthEventPublisherStub
      implements com.oauthserver.core.event.AuthEventPublisher {
    @Override
    public void publish(com.oauthserver.core.event.AuthEvent event) {}
  }

  @Test
  void tamperedSignatureIsRejected() {
    SignedJwt jwt = issueToken();
    String[] parts = jwt.compact().split("\\.");

    char[] signature = parts[2].toCharArray();
    signature[0] = signature[0] == 'A' ? 'B' : 'A';
    String tampered = parts[0] + "." + parts[1] + "." + new String(signature);

    assertThatThrownBy(
            () -> verifier().verify(tampered, "https://auth.example.com", "demo-client", null))
        .isInstanceOf(JwtVerificationException.class);
  }

  @Test
  void tamperedPayloadIsRejected() {
    SignedJwt jwt = issueToken();
    String[] parts = jwt.compact().split("\\.");
    String forgedPayload =
        java.util.Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                ("{\"sub\":\"admin\",\"iss\":\"https://auth.example.com\",\"aud\":[\"demo-client\"],\"exp\":9999999999}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));

    assertThatThrownBy(
            () ->
                verifier()
                    .verify(
                        parts[0] + "." + forgedPayload + "." + parts[2],
                        "https://auth.example.com",
                        "demo-client",
                        null))
        .isInstanceOf(JwtVerificationException.class);
  }

  @Test
  void unknownKidIsRejected() {
    SignedJwt jwt = issueToken();
    repository.clear();

    assertThatThrownBy(
            () -> verifier().verify(jwt.compact(), "https://auth.example.com", "demo-client", null))
        .isInstanceOf(JwtVerificationException.class);
  }

  @Test
  void wrongIssuerIsRejected() {
    SignedJwt jwt = issueToken();

    assertThatThrownBy(
            () -> verifier().verify(jwt.compact(), "https://evil.example.com", "demo-client", null))
        .isInstanceOf(JwtVerificationException.class);
  }

  @Test
  void algNoneIsRejected() {

    String header =
        java.util.Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString("{\"alg\":\"none\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    String payload =
        java.util.Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(
                "{\"sub\":\"admin\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));

    assertThatThrownBy(
            () ->
                verifier()
                    .verify(
                        header + "." + payload + ".",
                        "https://auth.example.com",
                        "demo-client",
                        null))
        .isInstanceOf(JwtVerificationException.class);
  }

  @Test
  void idTokenIsNotAcceptedWhereAnAccessTokenIsRequired() {
    SigningKey key = factory.generate(SigningAlgorithm.RS256);
    repository.save(key);
    SignedJwt idToken =
        JwtBuilder.create()
            .issuer("https://auth.example.com")
            .subject("user-123")
            .audience("demo-client")
            .type(JwtType.ID_TOKEN)
            .expiresIn(Duration.ofMinutes(10))
            .clock(fixedClock)
            .signWith(
                new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey())
            .build();

    assertThatThrownBy(
            () ->
                verifier()
                    .verify(
                        idToken.compact(),
                        "https://auth.example.com",
                        "demo-client",
                        JwtType.ACCESS_TOKEN))
        .isInstanceOf(JwtVerificationException.class)
        .hasMessageContaining("typ");
  }

  @Test
  void accessTokenIsAcceptedWhenTheExpectedTypeMatches() {
    SigningKey key = factory.generate(SigningAlgorithm.RS256);
    repository.save(key);
    SignedJwt accessToken =
        JwtBuilder.create()
            .issuer("https://auth.example.com")
            .subject("user-123")
            .audience("demo-client")
            .type(JwtType.ACCESS_TOKEN)
            .expiresIn(Duration.ofMinutes(10))
            .clock(fixedClock)
            .signWith(
                new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey())
            .build();

    JWTClaimsSet claims =
        verifier()
            .verify(
                accessToken.compact(),
                "https://auth.example.com",
                "demo-client",
                JwtType.ACCESS_TOKEN);

    assertThat(claims.getSubject()).isEqualTo("user-123");
  }

  @Test
  void builderRefusesToMintATokenWithoutAnIssuer() {
    SigningKey key = factory.generate(SigningAlgorithm.RS256);
    repository.save(key);
    SigningKeyMaterial material =
        new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey();

    assertThatThrownBy(
            () ->
                JwtBuilder.create()
                    .subject("user-123")
                    .audience("demo-client")
                    .clock(fixedClock)
                    .signWith(material)
                    .build())
        .isInstanceOf(NullPointerException.class);
  }

  @Test
  void retiringKeyExpiresEvenWhenRetirementSchedulerHasNotRun() {
    SignedJwt token = issueToken();
    String kid = repository.findActiveSigningKey().orElseThrow().kid();
    repository.updateStatus(
        kid,
        com.oauthserver.core.model.SigningKeyStatus.RETIRING,
        fixedClock.instant().plusSeconds(1));
    JwtVerifier later =
        new JwtVerifier(repository, Clock.offset(fixedClock, Duration.ofSeconds(1)));
    assertThatThrownBy(
            () -> later.verify(token.compact(), "https://auth.example.com", "demo-client", null))
        .isInstanceOf(JwtVerificationException.class)
        .hasMessageContaining("key");
  }

  @Test
  void acceptanceDeadlineMatchesTheVerifierClockTolerance() {
    SignedJwt token = issueToken();
    JwtVerifier within =
        new JwtVerifier(repository, Clock.fixed(token.expiresAt().plusSeconds(29), ZoneOffset.UTC));
    JWTClaimsSet claims =
        within.verify(token.compact(), "https://auth.example.com", "demo-client", null);
    assertThat(JwtVerifier.acceptanceDeadline(claims)).isEqualTo(token.expiresAt().plusSeconds(30));
    JwtVerifier ended =
        new JwtVerifier(repository, Clock.fixed(token.expiresAt().plusSeconds(30), ZoneOffset.UTC));
    assertThatThrownBy(
            () -> ended.verify(token.compact(), "https://auth.example.com", "demo-client", null))
        .isInstanceOf(JwtVerificationException.class);
  }

  @Test
  void customClaimsCannotOverrideTheIssuersReservedClaims() {
    for (String claim : new String[] {"iss", "sub", "aud", "exp", "iat", "jti"}) {
      assertThatThrownBy(() -> JwtBuilder.create().claim(claim, "replacement"))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  private JwtVerifier verifier() {
    return new JwtVerifier(repository, fixedClock);
  }

  private SignedJwt issueToken() {
    SigningKey key = factory.generate(SigningAlgorithm.RS256);
    repository.save(key);
    return JwtBuilder.create()
        .issuer("https://auth.example.com")
        .subject("user-123")
        .audience("demo-client")
        .expiresIn(Duration.ofMinutes(10))
        .clock(fixedClock)
        .signWith(new SigningKeyResolver(repository, encryptionService).resolveActiveSigningKey())
        .build();
  }
}
