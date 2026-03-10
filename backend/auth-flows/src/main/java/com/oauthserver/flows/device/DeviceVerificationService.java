package com.oauthserver.flows.device;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DeviceAuthorizationStatus;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.flows.UserAuthenticationOutcome;
import com.oauthserver.flows.UserAuthenticator;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * RFC 8628 §3.3 — the second screen. Everything that happens between the user reading a code
 * off a device and the device's next poll succeeding: resolving the code, signing the user in,
 * and recording the approval or the refusal.
 * <p>
 * This is the device flow's {@code AuthorizationRequestService} (ADR-0006): the verification
 * page in {@code auth-web} parses a form and renders HTML, and every decision — who the user
 * is, whether the code is still alive, what gets written — is made here, where it can be tested
 * without a servlet.
 */
public final class DeviceVerificationService {

    private final DeviceAuthorizationStore store;
    private final ClientRepository clientRepository;
    private final UserAuthenticator userAuthenticator;
    private final Clock clock;

    public DeviceVerificationService(DeviceAuthorizationStore store, ClientRepository clientRepository,
                                      UserAuthenticator userAuthenticator, Clock clock) {
        this.store = store;
        this.clientRepository = clientRepository;
        this.userAuthenticator = userAuthenticator;
        this.clock = clock;
    }

    /**
     * Resolves whatever the user typed.
     *
     * @return empty for an unknown code, a malformed one, an expired one, and one that has
     *         already been decided — all four collapsed deliberately. Telling them apart would
     *         let somebody working through the 20^8 code space learn which guesses were near
     *         misses, and the user-visible difference between "that code has expired" and "no
     *         such code" is nothing: either way they go back to the device and start again.
     */
    public Optional<DeviceAuthorization> findPending(String rawUserCode) {
        String userCode = DeviceUserCodes.normalize(rawUserCode);
        if (userCode == null) {
            return Optional.empty();
        }
        return store.findByUserCode(userCode)
                .filter(authorization -> authorization.status() == DeviceAuthorizationStatus.PENDING)
                .filter(authorization -> !authorization.isExpired(clock.instant()));
    }

    public Optional<Client> findClient(DeviceAuthorization authorization) {
        return clientRepository.findByClientId(authorization.clientId());
    }

    /**
     * Authenticates the user and binds them to the device authorization.
     * <p>
     * The credential check is {@link UserAuthenticator}, i.e. the same lockout, the same
     * constant-time comparison and the same LoginSucceeded/LoginFailed events as {@code /login} —
     * this screen is a second door into the same building, not a second building.
     */
    public DeviceSignInOutcome signIn(DeviceAuthorization authorization, String username, String password) {
        return switch (userAuthenticator.authenticate(username, password)) {
            case UserAuthenticationOutcome.LockedOut ignored -> new DeviceSignInOutcome.LockedOut();
            case UserAuthenticationOutcome.InvalidCredentials ignored -> new DeviceSignInOutcome.InvalidCredentials();
            case UserAuthenticationOutcome.Authenticated(var user, var at) -> {
                DeviceAuthorization bound = authorization.withAuthenticatedUser(user.id(), at, Hashes.randomToken());
                store.update(bound, remainingTtl(bound));
                yield new DeviceSignInOutcome.Success(bound);
            }
        };
    }

    /**
     * Whether this browser is the one that signed in, rather than merely somebody who knows the
     * user code.
     * <p>
     * {@link MessageDigest#isEqual} instead of {@code equals}: the handle is a bearer value, and
     * {@code String.equals} returns on the first differing byte. That is a weak oracle over a
     * 256-bit token, but it costs one method call to not have it.
     */
    public boolean isVerifiedBy(DeviceAuthorization authorization, String handle) {
        if (!authorization.isAuthenticated() || authorization.verificationHandle() == null || handle == null) {
            return false;
        }
        return MessageDigest.isEqual(authorization.verificationHandle().getBytes(StandardCharsets.UTF_8),
                handle.getBytes(StandardCharsets.UTF_8));
    }

    /** The user said yes — the device's next poll exchanges its code for tokens. */
    public void approve(DeviceAuthorization authorization) {
        store.update(authorization.withStatus(DeviceAuthorizationStatus.APPROVED), remainingTtl(authorization));
    }

    /**
     * The user said no.
     * <p>
     * The record is UPDATED, not deleted, and that is the whole point of the DENIED state: a
     * deleted device code is indistinguishable from one that never existed, so the device would
     * be told {@code invalid_grant} and — having no reason to believe anything had been decided —
     * would go on polling until the TTL ran out. RFC 8628 §3.5 wants it told {@code access_denied}
     * so it can stop and say so on screen.
     */
    public void deny(DeviceAuthorization authorization) {
        store.update(authorization.withStatus(DeviceAuthorizationStatus.DENIED), remainingTtl(authorization));
    }

    /** Never a fresh TTL: neither signing in nor approving may push a device code past the
     *  {@code expires_in} its client was already promised. */
    private Duration remainingTtl(DeviceAuthorization authorization) {
        Duration remaining = Duration.between(clock.instant(), authorization.expiresAt());
        return remaining.isNegative() ? Duration.ZERO : remaining;
    }
}
