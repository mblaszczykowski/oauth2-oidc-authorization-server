package com.oauthserver.flows;

import com.oauthserver.core.crypto.Hashes;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.RefreshTokenRepository;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.jwt.SignedJwt;
import java.time.Clock;
import java.time.Instant;
import java.util.Set;

public class RefreshTokenFlow extends AbstractTokenFlow<RefreshTokenFlowContext, User> {

  @Override
  @org.springframework.transaction.annotation.Transactional(
      noRollbackFor = RefreshTokenReuseException.class)
  public TokenResponse issueTokens(TokenRequest request) {
    return super.issueTokens(request);
  }

  private final ClientAuthenticator clientAuthenticator;
  private final RefreshTokenRepository refreshTokenRepository;
  private final UserRepository userRepository;
  private final AccessTokenIssuer accessTokenIssuer;
  private final RefreshTokenIssuer refreshTokenIssuer;
  private final String tokenPepper;

  public RefreshTokenFlow(
      ClientAuthenticator clientAuthenticator,
      RefreshTokenRepository refreshTokenRepository,
      UserRepository userRepository,
      AccessTokenIssuer accessTokenIssuer,
      RefreshTokenIssuer refreshTokenIssuer,
      AuthEventPublisher eventPublisher,
      String tokenPepper,
      Clock clock) {
    super(eventPublisher, clock);
    this.clientAuthenticator = clientAuthenticator;
    this.refreshTokenRepository = refreshTokenRepository;
    this.userRepository = userRepository;
    this.accessTokenIssuer = accessTokenIssuer;
    this.refreshTokenIssuer = refreshTokenIssuer;
    this.tokenPepper = tokenPepper;
  }

  @Override
  public GrantType grantType() {
    return GrantType.REFRESH_TOKEN;
  }

  @Override
  protected RefreshTokenFlowContext resolveGrant(TokenRequest request) {
    if (isBlank(request.refreshToken())) {
      throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "refresh_token is required");
    }
    Client client =
        clientAuthenticator.authenticate(
            request.clientId(), request.clientSecret(), request.authMethod());
    if (!client.supportsGrantType(GrantType.REFRESH_TOKEN)) {
      throw new OAuthException(
          OAuthErrorCode.UNAUTHORIZED_CLIENT, "Client does not have the refresh_token grant");
    }

    String tokenHash = Hashes.hmacSha256Hex(tokenPepper, request.refreshToken());

    RefreshToken stored =
        refreshTokenRepository
            .findByTokenHashForUpdate(tokenHash)
            .orElseThrow(
                () -> new OAuthException(OAuthErrorCode.INVALID_GRANT, "Unknown refresh_token"));

    if (!stored.clientId().equals(client.clientId())) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_GRANT, "Token was issued for a different client");
    }

    Instant now = clock.instant();
    if (stored.revoked()) {

      if (stored.revokedReason() == null || stored.revokedReason() == RevocationReason.ROTATED) {
        handleReuse(client, stored, now);
      }
      throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "Unknown refresh_token");
    }
    if (stored.isExpired(now) || refreshTokenIssuer.isFamilyExpired(stored, now)) {

      throw new OAuthException(OAuthErrorCode.INVALID_GRANT, "refresh_token has expired");
    }
    Set<String> requestedScope =
        (request.scope() == null || request.scope().isBlank())
            ? stored.scope()
            : Scopes.parse(request.scope());
    if (!stored.scope().containsAll(requestedScope)) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_SCOPE, "Cannot widen scope when refreshing a token");
    }

    return new RefreshTokenFlowContext(client, stored, requestedScope);
  }

  private void handleReuse(Client client, RefreshToken stored, Instant now) {
    refreshTokenRepository.revokeFamilyInCurrentTransaction(
        stored.familyId(), RevocationReason.REUSE_DETECTED);
    eventPublisher.publish(
        new AuthEvent.ReuseDetected(
            client.clientId(),
            stored.userId() != null ? stored.userId().toString() : null,
            stored.familyId(),
            now));

    throw new RefreshTokenReuseException();
  }

  @Override
  protected User authenticate(RefreshTokenFlowContext context) {
    return userRepository
        .findById(context.currentToken().userId())
        .orElseThrow(
            () ->
                new OAuthException(
                    OAuthErrorCode.SERVER_ERROR,
                    "User referenced by the refresh token no longer exists"));
  }

  @Override
  protected void authorize(User user, RefreshTokenFlowContext context) {
    if (!context.client().allowsAllScopes(context.scope())) {
      throw new OAuthException(
          OAuthErrorCode.INVALID_SCOPE, "Requested scope exceeds the client's current permissions");
    }
  }

  @Override
  protected TokenResponse buildTokens(User user, RefreshTokenFlowContext context) {
    SignedJwt accessToken =
        accessTokenIssuer.issue(user.id().toString(), context.client().clientId(), context.scope());

    IssuedRefreshToken rotated =
        refreshTokenIssuer.rotate(context.currentToken(), context.currentToken().scope());

    publishTokenIssued(
        context.client().clientId(), user.id().toString(), accessToken.jwtId(), "refresh_token");

    return new TokenResponse(
        accessToken.compact(),
        accessToken.expiresInSeconds(),
        rotated.rawValue(),
        context.scope(),
        user.id(),
        context.client().clientId(),
        null,
        context.currentToken().authTime());
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }
}
