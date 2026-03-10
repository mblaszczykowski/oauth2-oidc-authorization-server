package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DeviceAuthorizationStatus;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.model.User;
import com.oauthserver.flows.device.DeviceAuthorizationResponse;
import com.oauthserver.flows.device.DeviceAuthorizationService;
import com.oauthserver.flows.device.DeviceGrantException;
import com.oauthserver.flows.device.DeviceUserCodes;
import com.oauthserver.flows.device.InMemoryDeviceAuthorizationStore;
import com.oauthserver.jwt.AesGcmKeyEncryptionService;
import com.oauthserver.jwt.InMemorySigningKeyRepository;
import com.oauthserver.jwt.KeyEncryptionService;
import com.oauthserver.jwt.SigningKeyFactory;
import com.oauthserver.jwt.SigningKeyResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * RFC 8628 §3.5. Almost every assertion here is about an ERROR, and that is the feature: a
 * device with no browser learns what happened from nothing but the {@code error} member, so
 * getting {@code authorization_pending} / {@code slow_down} / {@code expired_token} /
 * {@code access_denied} right IS the grant. A television that cannot tell "the user has not
 * finished" from "your code died" either gives up on a working flow or polls a dead one until
 * someone unplugs it.
 * <p>
 * The device code is minted by the real {@link DeviceAuthorizationService} rather than written
 * into the store by hand, because "the issuer hashes it one way and the flow looks it up
 * another" is a bug that a hand-built fixture would hide and no test would ever see.
 */
class DeviceCodeFlowTest {

    private static final Instant NOW = Instant.parse("2026-08-23T12:00:00Z");
    private static final Duration DEVICE_CODE_TTL = Duration.ofMinutes(10);
    private static final Duration POLLING_INTERVAL = Duration.ofSeconds(5);

    private InMemoryClientRepository clientRepository;
    private InMemoryUserRepository userRepository;
    private InMemoryDeviceAuthorizationStore store;
    private AccessTokenIssuer accessTokenIssuer;
    private RefreshTokenIssuer refreshTokenIssuer;
    private List<AuthEvent> publishedEvents;
    private AuthEventPublisher eventPublisher;
    private ClientAuthenticator clientAuthenticator;
    private User user;

    @BeforeEach
    void setUp() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        clientRepository = new InMemoryClientRepository();
        userRepository = new InMemoryUserRepository();
        store = new InMemoryDeviceAuthorizationStore();
        publishedEvents = new ArrayList<>();
        eventPublisher = publishedEvents::add;

        InMemorySigningKeyRepository keyRepository = new InMemorySigningKeyRepository();
        byte[] kek = new byte[32];
        new SecureRandom().nextBytes(kek);
        KeyEncryptionService encryptionService = new AesGcmKeyEncryptionService(kek);
        keyRepository.save(new SigningKeyFactory(encryptionService, clock).generate(SigningAlgorithm.RS256));
        accessTokenIssuer = new AccessTokenIssuer(
                new SigningKeyResolver(keyRepository, encryptionService, clock), "https://auth.test",
                Duration.ofMinutes(10), clock);
        refreshTokenIssuer = new RefreshTokenIssuer(new InMemoryRefreshTokenRepository(), "pepper",
                Duration.ofDays(14), Duration.ofDays(30), clock);

        clientAuthenticator = new ClientAuthenticator(clientRepository, new PlainSecretVerifier());

        clientRepository.add(deviceClient("tv-client", Set.of(GrantType.DEVICE_CODE, GrantType.REFRESH_TOKEN)));
        user = new User(UUID.randomUUID(), "alice", "alice@example.com", "hash", true, NOW);
        userRepository.add(user);
    }

    @Test
    void anApprovedDeviceCodeIsExchangedForAnAccessTokenAndARefreshToken() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid profile");
        approve(deviceCode);

        TokenResponse response = flowAt(NOW).issueTokens(poll("tv-client", deviceCode));

        assertThat(response.accessToken()).isNotBlank();
        assertThat(response.refreshToken()).isNotBlank();
        assertThat(response.userId()).isEqualTo(user.id());
        assertThat(response.scope()).containsExactlyInAnyOrder("openid", "profile");
        assertThat(response.authTime())
                .as("auth_time is the moment the user signed in on the verification page")
                .isEqualTo(NOW);
        assertThat(publishedEvents).singleElement().isInstanceOfSatisfying(AuthEvent.TokenIssued.class, event -> {
            assertThat(event.clientId()).isEqualTo("tv-client");
            assertThat(event.userId()).isEqualTo(user.id().toString());
            assertThat(event.grantType()).isEqualTo("urn:ietf:params:oauth:grant-type:device_code");
        });
    }

    @Test
    void pollingBeforeTheUserHasActedIsAnsweredAuthorizationPending() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid");

        assertThatThrownBy(() -> flowAt(NOW).issueTokens(poll("tv-client", deviceCode)))
                .isInstanceOfSatisfying(DeviceGrantException.class, ex ->
                        assertThat(ex.error()).isEqualTo(DeviceGrantException.Error.AUTHORIZATION_PENDING));
    }

    @Test
    void pollingAgainInsideTheIntervalIsAnsweredSlowDown() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid");
        pollAndSwallow(NOW, deviceCode);

        assertThatThrownBy(() -> flowAt(NOW.plusSeconds(1)).issueTokens(poll("tv-client", deviceCode)))
                .isInstanceOfSatisfying(DeviceGrantException.class, ex ->
                        assertThat(ex.error()).isEqualTo(DeviceGrantException.Error.SLOW_DOWN));
    }

    @Test
    void everySlowDownPermanentlyRaisesTheIntervalByFiveSeconds() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid");
        pollAndSwallow(NOW, deviceCode);

        pollAndSwallow(NOW.plusSeconds(1), deviceCode);
        assertThat(storedInterval(deviceCode)).isEqualTo(Duration.ofSeconds(10));

        pollAndSwallow(NOW.plusSeconds(2), deviceCode);
        assertThat(storedInterval(deviceCode))
                .as("RFC 8628 §3.5: the increase is permanent, so it accumulates")
                .isEqualTo(Duration.ofSeconds(15));
    }

    @Test
    void aClientThatWaitsOutTheRaisedIntervalIsBackToAuthorizationPending() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid");
        pollAndSwallow(NOW, deviceCode);
        pollAndSwallow(NOW.plusSeconds(1), deviceCode);

        // The gate was armed at NOW for the ORIGINAL 5s; the punishment is the raised interval
        // the client must respect from here on, not a lockout.
        assertThatThrownBy(() -> flowAt(NOW.plusSeconds(6)).issueTokens(poll("tv-client", deviceCode)))
                .isInstanceOfSatisfying(DeviceGrantException.class, ex ->
                        assertThat(ex.error()).isEqualTo(DeviceGrantException.Error.AUTHORIZATION_PENDING));
    }

    @Test
    void aDeviceAuthorizationTheUserRejectedIsAnsweredAccessDenied() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid");
        setStatus(deviceCode, DeviceAuthorizationStatus.DENIED);

        assertThatThrownBy(() -> flowAt(NOW).issueTokens(poll("tv-client", deviceCode)))
                .isInstanceOfSatisfying(DeviceGrantException.class, ex ->
                        assertThat(ex.error()).isEqualTo(DeviceGrantException.Error.ACCESS_DENIED));
    }

    @Test
    void aDeviceCodePastItsTtlIsAnsweredExpiredTokenEvenThoughTheStoreStillHasIt() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid");
        approve(deviceCode);

        // Valkey would normally have evicted it; the flow must not depend on that having
        // happened yet, which is the same belt-and-braces check PushedAuthorizationRequestService
        // makes against its own TTL.
        assertThatThrownBy(() -> flowAt(NOW.plus(DEVICE_CODE_TTL).plusSeconds(1))
                .issueTokens(poll("tv-client", deviceCode)))
                .isInstanceOfSatisfying(DeviceGrantException.class, ex ->
                        assertThat(ex.error()).isEqualTo(DeviceGrantException.Error.EXPIRED_TOKEN));
    }

    @Test
    void anExpiredDeviceCodeIsReportedAsExpiredRatherThanPending() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid");

        // Expiry is checked BEFORE the status, so a device that never got approved is told to
        // start over instead of being left polling a dead code forever.
        assertThatThrownBy(() -> flowAt(NOW.plus(DEVICE_CODE_TTL))
                .issueTokens(poll("tv-client", deviceCode)))
                .isInstanceOfSatisfying(DeviceGrantException.class, ex ->
                        assertThat(ex.error()).isEqualTo(DeviceGrantException.Error.EXPIRED_TOKEN));
    }

    @Test
    void aDeviceCodeCanOnlyBeExchangedOnce() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid");
        approve(deviceCode);
        DeviceCodeFlow flow = flowAt(NOW);

        assertThat(flow.issueTokens(poll("tv-client", deviceCode)).accessToken()).isNotBlank();

        assertThatThrownBy(() -> flow.issueTokens(poll("tv-client", deviceCode)))
                .as("the second exchange must not mint a second token family")
                .isInstanceOfSatisfying(OAuthException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));
    }

    @Test
    void anotherClientCannotExchangeADeviceCodeItDidNotRequest() {
        clientRepository.add(deviceClient("other-client", Set.of(GrantType.DEVICE_CODE)));
        String deviceCode = startDeviceAuthorization("tv-client", "openid");
        approve(deviceCode);

        assertThatThrownBy(() -> flowAt(NOW).issueTokens(poll("other-client", deviceCode)))
                .isInstanceOfSatisfying(OAuthException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));
    }

    @Test
    void aClientWithoutTheDeviceGrantIsRejected() {
        clientRepository.add(deviceClient("web-client", Set.of(GrantType.AUTHORIZATION_CODE)));
        String deviceCode = startDeviceAuthorization("tv-client", "openid");
        approve(deviceCode);

        assertThatThrownBy(() -> flowAt(NOW).issueTokens(poll("web-client", deviceCode)))
                .isInstanceOfSatisfying(OAuthException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.UNAUTHORIZED_CLIENT));
    }

    @Test
    void anUnknownDeviceCodeIsRejectedAsAnInvalidGrant() {
        assertThatThrownBy(() -> flowAt(NOW).issueTokens(poll("tv-client", "not-a-device-code")))
                .isInstanceOfSatisfying(OAuthException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_GRANT));
    }

    @Test
    void aMissingDeviceCodeIsRejectedAsAnInvalidRequest() {
        assertThatThrownBy(() -> flowAt(NOW).issueTokens(poll("tv-client", null)))
                .isInstanceOfSatisfying(OAuthException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_REQUEST));
    }

    @Test
    void noRefreshTokenIsIssuedToAClientThatIsNotAllowedTheRefreshGrant() {
        clientRepository.add(deviceClient("no-refresh-client", Set.of(GrantType.DEVICE_CODE)));
        String deviceCode = startDeviceAuthorization("no-refresh-client", "openid");
        approve(deviceCode);

        TokenResponse response = flowAt(NOW).issueTokens(poll("no-refresh-client", deviceCode));

        assertThat(response.accessToken()).isNotBlank();
        assertThat(response.refreshToken())
                .as("a credential the client is not registered to redeem is worse than none")
                .isNull();
    }

    @Test
    void aScopeTheClientLostSinceTheDeviceAuthorizationStartedIsRejected() {
        String deviceCode = startDeviceAuthorization("tv-client", "openid profile");
        approve(deviceCode);
        clientRepository.add(deviceClient("tv-client", Set.of(GrantType.DEVICE_CODE, GrantType.REFRESH_TOKEN),
                Set.of("openid")));

        assertThatThrownBy(() -> flowAt(NOW).issueTokens(poll("tv-client", deviceCode)))
                .isInstanceOfSatisfying(OAuthException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(OAuthErrorCode.INVALID_SCOPE));
    }

    @Test
    void theUserCodeIsEightCharactersFromAnAlphabetWithNoConfusablePairs() {
        DeviceAuthorizationResponse issued = deviceAuthorizationServiceAt(NOW)
                .authorize("tv-client", "secret", "openid");

        assertThat(issued.userCode()).matches("[A-Z]{4}-[A-Z]{4}");
        assertThat(issued.userCode().replace("-", ""))
                .as("0/O, 1/I/L, 5/S, 2/Z and U/V must not be tellable apart on a bad screen")
                .matches("[ABCDEFGHJKMNPQRTVWXY]{8}");
        assertThat(issued.verificationUri()).isEqualTo("https://auth.test/device");
        assertThat(issued.verificationUriComplete()).isEqualTo("https://auth.test/device?user_code=" + issued.userCode());
        assertThat(issued.expiresInSeconds()).isEqualTo(DEVICE_CODE_TTL.toSeconds());
        assertThat(issued.intervalSeconds()).isEqualTo(POLLING_INTERVAL.toSeconds());
    }

    // ---------------------------------------------------------------- helpers

    /** The single place that knows {@code TokenRequest}'s shape, and the single place that
     *  knows the device code currently travels in the {@code code} slot — see the comment in
     *  {@code DeviceCodeFlow.resolveGrant}. */
    private TokenRequest poll(String clientId, String deviceCode) {
        return new TokenRequest(GrantType.DEVICE_CODE.wireValue(), clientId, "secret", deviceCode,
                null, null, null, null, null);
    }

    private String startDeviceAuthorization(String clientId, String scope) {
        return deviceAuthorizationServiceAt(NOW).authorize(clientId, "secret", scope).deviceCode();
    }

    private DeviceAuthorizationService deviceAuthorizationServiceAt(Instant instant) {
        return new DeviceAuthorizationService(clientAuthenticator, store, "https://auth.test",
                DEVICE_CODE_TTL, POLLING_INTERVAL, Clock.fixed(instant, ZoneOffset.UTC));
    }

    private DeviceCodeFlow flowAt(Instant instant) {
        return new DeviceCodeFlow(clientAuthenticator, store, userRepository, accessTokenIssuer,
                refreshTokenIssuer, eventPublisher, Clock.fixed(instant, ZoneOffset.UTC));
    }

    /** What the verification page does, without dragging its collaborators into a flow test. */
    private void approve(String deviceCode) {
        DeviceAuthorization stored = stored(deviceCode);
        store.update(stored.withAuthenticatedUser(user.id(), NOW, "handle")
                .withStatus(DeviceAuthorizationStatus.APPROVED), DEVICE_CODE_TTL);
    }

    private void setStatus(String deviceCode, DeviceAuthorizationStatus status) {
        store.update(stored(deviceCode).withStatus(status), DEVICE_CODE_TTL);
    }

    private Duration storedInterval(String deviceCode) {
        return stored(deviceCode).interval();
    }

    private DeviceAuthorization stored(String deviceCode) {
        return store.findByDeviceCodeHash(Hashes.sha256Hex(deviceCode)).orElseThrow();
    }

    /** A poll whose rejection is the point of the NEXT assertion, not this one. */
    private void pollAndSwallow(Instant instant, String deviceCode) {
        try {
            flowAt(instant).issueTokens(poll("tv-client", deviceCode));
        } catch (DeviceGrantException expected) {
            // every poll before approval ends in a §3.5 error — that is the protocol
        }
    }

    private static Client deviceClient(String clientId, Set<GrantType> grantTypes) {
        return deviceClient(clientId, grantTypes, Set.of("openid", "profile", "email"));
    }

    private static Client deviceClient(String clientId, Set<GrantType> grantTypes, Set<String> scopes) {
        return new Client(clientId, "secret", "Living room TV", true, Set.of(), grantTypes, scopes,
                TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, NOW, NOW);
    }

    /** The code is read off a screen and retyped, so the only spellings that must not work are
     *  the ones that are not that code at all. */
    @Test
    void aUserCodeIsAcceptedInLowerCaseAndWithoutItsDash() {
        DeviceAuthorizationResponse issued = deviceAuthorizationServiceAt(NOW)
                .authorize("tv-client", "secret", "openid");
        String normalized = issued.userCode().replace("-", "");

        assertThat(DeviceUserCodes.normalize(issued.userCode().toLowerCase())).isEqualTo(normalized);
        assertThat(DeviceUserCodes.normalize(normalized.toLowerCase())).isEqualTo(normalized);
        assertThat(DeviceUserCodes.normalize("not a code")).isNull();
    }
}
