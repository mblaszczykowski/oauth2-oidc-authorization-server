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
import java.util.Optional;

public final class DeviceVerificationService {

  private final DeviceAuthorizationStore store;
  private final ClientRepository clientRepository;
  private final UserAuthenticator userAuthenticator;
  private final Clock clock;

  public DeviceVerificationService(
      DeviceAuthorizationStore store,
      ClientRepository clientRepository,
      UserAuthenticator userAuthenticator,
      Clock clock) {
    this.store = store;
    this.clientRepository = clientRepository;
    this.userAuthenticator = userAuthenticator;
    this.clock = clock;
  }

  public Optional<DeviceAuthorization> findPending(String rawUserCode) {
    String userCode = DeviceUserCodes.normalize(rawUserCode);
    if (userCode == null) {
      return Optional.empty();
    }
    return store
        .findByUserCode(userCode)
        .filter(authorization -> authorization.status() == DeviceAuthorizationStatus.PENDING)
        .filter(authorization -> !authorization.isExpired(clock.instant()));
  }

  public Optional<Client> findClient(DeviceAuthorization authorization) {
    return clientRepository.findByClientId(authorization.clientId());
  }

  public DeviceSignInOutcome signIn(
      DeviceAuthorization authorization, String username, String password) {
    return switch (userAuthenticator.authenticate(username, password)) {
      case UserAuthenticationOutcome.LockedOut ignored -> new DeviceSignInOutcome.LockedOut();
      case UserAuthenticationOutcome.InvalidCredentials ignored ->
          new DeviceSignInOutcome.InvalidCredentials();
      case UserAuthenticationOutcome.Authenticated(var user, var at) -> {
        DeviceAuthorization bound =
            authorization.withAuthenticatedUser(user.id(), at, Hashes.randomToken());
        if (!clock.instant().isBefore(bound.expiresAt())
            || !store.compareAndSet(authorization, bound, remainingTtl(bound))) {
          yield new DeviceSignInOutcome.InvalidCredentials();
        }
        yield new DeviceSignInOutcome.Success(bound);
      }
    };
  }

  public boolean isVerifiedBy(DeviceAuthorization authorization, String handle) {
    if (!authorization.isAuthenticated()
        || authorization.verificationHandle() == null
        || handle == null) {
      return false;
    }
    return MessageDigest.isEqual(
        authorization.verificationHandle().getBytes(StandardCharsets.UTF_8),
        handle.getBytes(StandardCharsets.UTF_8));
  }

  public boolean approve(DeviceAuthorization authorization) {
    return authorization.isAuthenticated()
        && clock.instant().isBefore(authorization.expiresAt())
        && store.compareAndSet(
            authorization,
            authorization.withStatus(DeviceAuthorizationStatus.APPROVED),
            remainingTtl(authorization));
  }

  public boolean deny(DeviceAuthorization authorization) {
    return authorization.isAuthenticated()
        && clock.instant().isBefore(authorization.expiresAt())
        && store.compareAndSet(
            authorization,
            authorization.withStatus(DeviceAuthorizationStatus.DENIED),
            remainingTtl(authorization));
  }

  private Duration remainingTtl(DeviceAuthorization authorization) {
    Duration remaining = Duration.between(clock.instant(), authorization.expiresAt());
    return remaining.isNegative() ? Duration.ZERO : remaining;
  }
}
