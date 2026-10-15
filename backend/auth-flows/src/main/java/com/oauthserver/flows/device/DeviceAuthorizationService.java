package com.oauthserver.flows.device;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DeviceAuthorizationStatus;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.flows.ClientAuthenticator;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;

public final class DeviceAuthorizationService {

  private static final int USER_CODE_ATTEMPTS = 5;

  private final ClientAuthenticator clientAuthenticator;
  private final DeviceAuthorizationStore store;
  private final String issuer;
  private final Duration ttl;
  private final Duration pollingInterval;
  private final Clock clock;

  public DeviceAuthorizationService(
      ClientAuthenticator clientAuthenticator,
      DeviceAuthorizationStore store,
      String issuer,
      Duration ttl,
      Duration pollingInterval,
      Clock clock) {
    this.clientAuthenticator = clientAuthenticator;
    this.store = store;
    this.issuer = issuer;
    this.ttl = ttl;
    this.pollingInterval = pollingInterval;
    this.clock = clock;
  }

  public DeviceAuthorizationResponse authorize(
      String clientId, String clientSecret, String rawScope) {
    return authorize(clientId, clientSecret, rawScope, null);
  }

  public DeviceAuthorizationResponse authorize(
      String clientId, String clientSecret, String rawScope, TokenEndpointAuthMethod authMethod) {
    Client client = clientAuthenticator.authenticate(clientId, clientSecret, authMethod);
    if (!client.supportsGrantType(GrantType.DEVICE_CODE)) {
      throw new OAuthException(
          OAuthErrorCode.UNAUTHORIZED_CLIENT, "Client does not have the device_code grant", false);
    }

    Set<String> requestedScope =
        (rawScope == null || rawScope.isBlank()) ? client.allowedScopes() : Scopes.parse(rawScope);
    if (!client.allowsAllScopes(requestedScope)) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_SCOPE, "Requested scope exceeds the client's permissions", false);
    }

    String deviceCode = Hashes.randomToken();
    Instant now = clock.instant();

    for (int attempt = 0; attempt < USER_CODE_ATTEMPTS; attempt++) {
      String userCode = DeviceUserCodes.generate();
      DeviceAuthorization authorization =
          new DeviceAuthorization(
              Hashes.sha256Hex(deviceCode),
              userCode,
              client.clientId(),
              requestedScope,
              DeviceAuthorizationStatus.PENDING,
              null,
              null,
              null,
              pollingInterval,
              null,
              now,
              now.plus(ttl));

      if (store.create(authorization, ttl)) {
        return new DeviceAuthorizationResponse(
            deviceCode,
            DeviceUserCodes.format(userCode),
            verificationUri(),
            verificationUriComplete(userCode),
            ttl.toSeconds(),
            pollingInterval.toSeconds());
      }
    }
    throw new OAuthException(
        OAuthErrorCode.SERVER_ERROR, "Could not allocate a unique user_code", false);
  }

  private String verificationUri() {
    return issuer + "/device";
  }

  private String verificationUriComplete(String userCode) {
    return verificationUri()
        + "?user_code="
        + URLEncoder.encode(DeviceUserCodes.format(userCode), StandardCharsets.UTF_8);
  }
}
