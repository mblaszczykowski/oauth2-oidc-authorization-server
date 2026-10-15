package com.oauthserver.flows.device;

import static org.assertj.core.api.Assertions.assertThat;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DeviceAuthorizationStatus;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.LoginAttemptStore;
import com.oauthserver.core.port.SecretVerifier;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.flows.ClientAuthenticator;
import com.oauthserver.flows.UserAuthenticator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class DeviceVerificationServiceTest {

  private static final Instant NOW = Instant.parse("2026-08-23T12:00:00Z");
  private static final Duration TTL = Duration.ofMinutes(10);

  private InMemoryDeviceAuthorizationStore store;
  private List<AuthEvent> events;
  private Set<String> lockedOut;
  private User user;
  private ClientRepository clientRepository;
  private UserAuthenticator userAuthenticator;

  @BeforeEach
  void setUp() {
    store = new InMemoryDeviceAuthorizationStore();
    events = new ArrayList<>();
    lockedOut = new HashSet<>();
    user =
        new User(
            UUID.randomUUID(),
            "alice",
            "alice@example.com",
            "hash:secret1234",
            true,
            NOW,
            Set.of());

    Client client =
        new Client(
            "tv-client",
            "hash:tv-secret",
            "Living room TV",
            true,
            Set.of(),
            Set.of(GrantType.DEVICE_CODE),
            Set.of("openid", "profile"),
            TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
            NOW,
            NOW);

    clientRepository =
        new ClientRepository() {
          @Override
          public Optional<Client> findByClientId(String clientId) {
            return client.clientId().equals(clientId) ? Optional.of(client) : Optional.empty();
          }

          @Override
          public List<Client> findAll() {
            return List.of(client);
          }

          @Override
          public Client save(Client toSave) {
            return toSave;
          }

          @Override
          public void deleteByClientId(String clientId) {}
        };

    UserRepository userRepository =
        new UserRepository() {
          @Override
          public Optional<User> findById(UUID id) {
            return user.id().equals(id) ? Optional.of(user) : Optional.empty();
          }

          @Override
          public Optional<User> findByUsername(String username) {
            return user.username().equals(username) ? Optional.of(user) : Optional.empty();
          }

          @Override
          public User save(User toSave) {
            return toSave;
          }
        };

    SecretVerifier secretVerifier =
        new SecretVerifier() {
          @Override
          public boolean matches(String rawSecret, String encodedHash) {
            return encodedHash.equals("hash:" + rawSecret);
          }

          @Override
          public String encode(String rawSecret) {
            return "hash:" + rawSecret;
          }
        };

    LoginAttemptStore loginAttemptStore =
        new LoginAttemptStore() {
          @Override
          public void recordFailure(String username) {}

          @Override
          public boolean isLocked(String username) {
            return lockedOut.contains(username);
          }

          @Override
          public void reset(String username) {
            lockedOut.remove(username);
          }
        };

    AuthEventPublisher eventPublisher = events::add;
    userAuthenticator =
        new UserAuthenticator(
            userRepository,
            secretVerifier,
            loginAttemptStore,
            eventPublisher,
            Clock.fixed(NOW, ZoneOffset.UTC));

    new DeviceAuthorizationService(
            new ClientAuthenticator(clientRepository, secretVerifier),
            store,
            "https://auth.test",
            TTL,
            Duration.ofSeconds(5),
            Clock.fixed(NOW, ZoneOffset.UTC))
        .authorize("tv-client", "tv-secret", "openid profile");
  }

  @Test
  void aUserCodeIsResolvedRegardlessOfCaseSpacingOrItsDash() {
    String displayed = DeviceUserCodes.format(anyStoredUserCode());

    assertThat(serviceAt(NOW).findPending(displayed)).isPresent();
    assertThat(serviceAt(NOW).findPending(displayed.toLowerCase())).isPresent();
    assertThat(serviceAt(NOW).findPending(displayed.replace("-", " "))).isPresent();
  }

  @Test
  void anUnknownOrMalformedUserCodeResolvesToNothing() {
    assertThat(serviceAt(NOW).findPending("ABCD-EFGH")).isEmpty();
    assertThat(serviceAt(NOW).findPending("nope")).isEmpty();
    assertThat(serviceAt(NOW).findPending(null)).isEmpty();
  }

  @Test
  void anExpiredDeviceAuthorizationIsNoLongerOffered() {
    assertThat(serviceAt(NOW.plus(TTL)).findPending(anyStoredUserCode()))
        .as("the store's TTL is not the only line of defense — an unevicted entry is still dead")
        .isEmpty();
  }

  @Test
  void signingInBindsTheUserAndHandsTheBrowserAVerificationHandle() {
    DeviceAuthorization pending = pending();

    DeviceSignInOutcome outcome = serviceAt(NOW).signIn(pending, "alice", "secret1234");

    assertThat(outcome)
        .isInstanceOfSatisfying(
            DeviceSignInOutcome.Success.class,
            success -> {
              assertThat(success.authorization().isAuthenticated()).isTrue();
              assertThat(success.authorization().userId()).isEqualTo(user.id());
              assertThat(success.authorization().authenticatedAt()).isEqualTo(NOW);
              assertThat(success.authorization().verificationHandle()).isNotBlank();
              assertThat(success.authorization().status())
                  .as("signing in is not consenting — the device is still waiting")
                  .isEqualTo(DeviceAuthorizationStatus.PENDING);
            });
    assertThat(store.findByUserCode(pending.userCode()).orElseThrow().isAuthenticated()).isTrue();
    assertThat(events).singleElement().isInstanceOf(AuthEvent.LoginSucceeded.class);
  }

  @Test
  void aWrongPasswordBindsNobodyAndIsRecordedAsAFailedLogin() {
    DeviceAuthorization pending = pending();

    assertThat(serviceAt(NOW).signIn(pending, "alice", "wrong"))
        .isInstanceOf(DeviceSignInOutcome.InvalidCredentials.class);
    assertThat(store.findByUserCode(pending.userCode()).orElseThrow().isAuthenticated()).isFalse();
    assertThat(events).singleElement().isInstanceOf(AuthEvent.LoginFailed.class);
  }

  @Test
  void anUnknownUsernameIsAnsweredExactlyLikeAWrongPassword() {
    assertThat(serviceAt(NOW).signIn(pending(), "mallory", "secret1234"))
        .isInstanceOf(DeviceSignInOutcome.InvalidCredentials.class);
  }

  @Test
  void aLockedOutUserIsToldSoRatherThanBeingCalledWrong() {
    lockedOut.add("alice");

    assertThat(serviceAt(NOW).signIn(pending(), "alice", "secret1234"))
        .isInstanceOf(DeviceSignInOutcome.LockedOut.class);
  }

  @Test
  void onlyTheBrowserThatSignedInCanSubmitTheDecision() {
    DeviceVerificationService service = serviceAt(NOW);
    DeviceAuthorization bound =
        ((DeviceSignInOutcome.Success) service.signIn(pending(), "alice", "secret1234"))
            .authorization();

    assertThat(service.isVerifiedBy(bound, bound.verificationHandle())).isTrue();
    assertThat(service.isVerifiedBy(bound, "guessed-handle"))
        .as("the user code alone is readable across a room — it cannot be the only proof")
        .isFalse();
    assertThat(service.isVerifiedBy(bound, null)).isFalse();
    assertThat(service.isVerifiedBy(pending(), null))
        .as("nobody has signed in for this one yet")
        .isFalse();
  }

  @Test
  void denyingRecordsAccessDeniedRatherThanDeletingTheAuthorization() {
    DeviceAuthorization pending = authenticated();

    assertThat(serviceAt(NOW).deny(pending)).isTrue();

    assertThat(store.findByDeviceCodeHash(pending.deviceCodeHash()))
        .as("a deleted record would be answered invalid_grant and the device would keep polling")
        .hasValueSatisfying(
            stored -> assertThat(stored.status()).isEqualTo(DeviceAuthorizationStatus.DENIED));
  }

  @Test
  void aDecidedCodeIsNoLongerOfferedToTheVerificationPage() {
    DeviceAuthorization pending = authenticated();
    assertThat(serviceAt(NOW).approve(pending)).isTrue();

    assertThat(serviceAt(NOW).findPending(pending.userCode()))
        .as("re-approving, or denying after approving, must not be reachable from a stale tab")
        .isEmpty();
  }

  @Test
  void approvingHalfWayThroughDoesNotBuyTheDeviceMoreTimeThanExpiresInPromised() {
    DeviceAuthorization pending = authenticated();

    assertThat(serviceAt(NOW.plusSeconds(120)).approve(pending)).isTrue();

    assertThat(store.ttlOf(pending.deviceCodeHash()))
        .as("a fresh TTL here would silently outlive the expires_in the device was given")
        .isEqualTo(TTL.minusSeconds(120));
  }

  @Test
  void staleDecisionCannotRestoreAConsumedDeviceAuthorization() {
    DeviceAuthorization bound = authenticated();
    assertThat(serviceAt(NOW).approve(bound)).isTrue();
    assertThat(store.consume(bound.deviceCodeHash())).isPresent();
    assertThat(serviceAt(NOW).approve(bound)).isFalse();
    assertThat(serviceAt(NOW).deny(bound)).isFalse();
    assertThat(store.findByDeviceCodeHash(bound.deviceCodeHash())).isEmpty();
  }

  @Test
  void decisionsRequireAuthenticationAndCannotOverrideAnEarlierDecision() {
    assertThat(serviceAt(NOW).approve(pending())).isFalse();
    assertThat(serviceAt(NOW).deny(pending())).isFalse();
    DeviceAuthorization bound = authenticated();
    assertThat(serviceAt(NOW).deny(bound)).isTrue();
    assertThat(serviceAt(NOW).approve(bound)).isFalse();
  }

  private DeviceAuthorization authenticated() {
    return ((DeviceSignInOutcome.Success) serviceAt(NOW).signIn(pending(), "alice", "secret1234"))
        .authorization();
  }

  private DeviceVerificationService serviceAt(Instant instant) {
    return new DeviceVerificationService(
        store, clientRepository, userAuthenticator, Clock.fixed(instant, ZoneOffset.UTC));
  }

  private DeviceAuthorization pending() {
    return serviceAt(NOW).findPending(anyStoredUserCode()).orElseThrow();
  }

  private String anyStoredUserCode() {
    return store.anyUserCode();
  }
}
