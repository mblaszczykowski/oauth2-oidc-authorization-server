package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DevicePollDecision;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.flows.device.DeviceGrantException;
import com.oauthserver.jwt.SignedJwt;
import java.time.Clock;
import java.time.Instant;

public class DeviceCodeFlow extends AbstractTokenFlow<DeviceCodeFlowContext, User> {

  private final ClientAuthenticator clientAuthenticator;
  private final DeviceAuthorizationStore deviceAuthorizationStore;
  private final UserRepository userRepository;
  private final AccessTokenIssuer accessTokenIssuer;
  private final RefreshTokenIssuer refreshTokenIssuer;

  public DeviceCodeFlow(
      ClientAuthenticator clientAuthenticator,
      DeviceAuthorizationStore deviceAuthorizationStore,
      UserRepository userRepository,
      AccessTokenIssuer accessTokenIssuer,
      RefreshTokenIssuer refreshTokenIssuer,
      AuthEventPublisher eventPublisher,
      Clock clock) {
    super(eventPublisher, clock);
    this.clientAuthenticator = clientAuthenticator;
    this.deviceAuthorizationStore = deviceAuthorizationStore;
    this.userRepository = userRepository;
    this.accessTokenIssuer = accessTokenIssuer;
    this.refreshTokenIssuer = refreshTokenIssuer;
  }

  @Override
  public GrantType grantType() {
    return GrantType.DEVICE_CODE;
  }

  @Override
  protected DeviceCodeFlowContext resolveGrant(TokenRequest request) {

    String deviceCode = request.deviceCode();
    if (deviceCode == null || deviceCode.isBlank()) {
      throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "device_code is required");
    }
    Client client =
        clientAuthenticator.authenticate(
            request.clientId(), request.clientSecret(), request.authMethod());
    if (!client.supportsGrantType(GrantType.DEVICE_CODE)) {
      throw new OAuthException(
          OAuthErrorCode.UNAUTHORIZED_CLIENT, "Client does not have the device_code grant");
    }

    DeviceAuthorization authorization =
        deviceAuthorizationStore
            .findByDeviceCodeHash(Hashes.sha256Hex(deviceCode))
            .orElseThrow(
                () ->
                    new OAuthException(
                        OAuthErrorCode.INVALID_GRANT,
                        "Device code unknown, expired, or already used"));

    if (!authorization.clientId().equals(client.clientId())) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_GRANT, "Device code was issued for a different client");
    }

    Instant now = clock.instant();
    if (authorization.isExpired(now)) {
      throw new DeviceGrantException(
          DeviceGrantException.Error.EXPIRED_TOKEN,
          "The device_code has expired — start a new device authorization");
    }

    return switch (authorization.status()) {
      case DENIED ->
          throw new DeviceGrantException(
              DeviceGrantException.Error.ACCESS_DENIED, "The user denied the request");
      case PENDING -> throw stillWaiting(authorization, now);

      case APPROVED ->
          new DeviceCodeFlowContext(
              client,
              deviceAuthorizationStore
                  .consume(authorization.deviceCodeHash())
                  .orElseThrow(
                      () ->
                          new OAuthException(
                              OAuthErrorCode.INVALID_GRANT,
                              "Device code unknown, expired, or already used")));
    };
  }

  private DeviceGrantException stillWaiting(DeviceAuthorization authorization, Instant now) {
    DevicePollDecision decision = deviceAuthorizationStore.registerPoll(authorization, now);
    if (decision.tooSoon()) {
      return new DeviceGrantException(
          DeviceGrantException.Error.SLOW_DOWN,
          "Polling faster than the interval — wait at least "
              + decision.interval().toSeconds()
              + " seconds");
    }
    return new DeviceGrantException(
        DeviceGrantException.Error.AUTHORIZATION_PENDING,
        "The user has not yet completed authorization");
  }

  @Override
  protected User authenticate(DeviceCodeFlowContext context) {
    return userRepository
        .findById(context.authorization().userId())
        .orElseThrow(
            () ->
                new OAuthException(
                    OAuthErrorCode.SERVER_ERROR,
                    "User referenced by the device authorization no longer exists"));
  }

  @Override
  protected void authorize(User user, DeviceCodeFlowContext context) {
    if (!context.client().allowsAllScopes(context.authorization().requestedScope())) {

      throw new OAuthException(
          OAuthErrorCode.INVALID_SCOPE,
          "Scope from the device authorization exceeds the client's current permissions");
    }
  }

  @Override
  protected TokenResponse buildTokens(User user, DeviceCodeFlowContext context) {
    DeviceAuthorization authorization = context.authorization();
    SignedJwt accessToken =
        accessTokenIssuer.issue(
            user.id().toString(), context.client().clientId(), authorization.requestedScope());

    String refreshToken =
        context.client().supportsGrantType(GrantType.REFRESH_TOKEN)
            ? refreshTokenIssuer
                .issueNew(
                    context.client().clientId(),
                    user.id(),
                    authorization.requestedScope(),
                    authorization.authenticatedAt())
                .rawValue()
            : null;

    publishTokenIssued(
        context.client().clientId(),
        user.id().toString(),
        accessToken.jwtId(),
        GrantType.DEVICE_CODE.wireValue());

    return new TokenResponse(
        accessToken.compact(),
        accessToken.expiresInSeconds(),
        refreshToken,
        authorization.requestedScope(),
        user.id(),
        context.client().clientId(),
        null,
        authorization.authenticatedAt());
  }
}
