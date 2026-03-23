package com.oauthserver.web.userinfo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.jwt.JwtVerificationException;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.oidc.UserInfoService;
import com.oauthserver.web.security.AccessTokenAuthenticator;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class UserInfoControllerTest {

  @Test
  void missingAuthorizationHeaderIsRejected() {
    UserInfoController controller =
        new UserInfoController(
            authenticator(mock(JwtVerifier.class), mock(TokenRevocationStore.class)),
            new UserInfoService(),
            mock(UserRepository.class));

    assertThatThrownBy(() -> controller.userinfo(null))
        .isInstanceOfSatisfying(
            OAuthException.class,
            e -> assertThat(e.errorCode()).isEqualTo(OAuthErrorCode.INVALID_TOKEN));
  }

  @Test
  void revokedTokenIsRejectedDespiteValidSignature() throws Exception {
    JwtVerifier verifier = mock(JwtVerifier.class);
    JWTClaimsSet claims =
        new JWTClaimsSet.Builder().subject(UUID.randomUUID().toString()).jwtID("jti-1").build();
    when(verifier.verify(eq("good-token"), any(), any(), any())).thenReturn(claims);

    TokenRevocationStore revocationStore = mock(TokenRevocationStore.class);
    when(revocationStore.isRevoked("jti-1")).thenReturn(true);

    UserInfoController controller =
        new UserInfoController(
            authenticator(verifier, revocationStore),
            new UserInfoService(),
            mock(UserRepository.class));

    assertThatThrownBy(() -> controller.userinfo("Bearer good-token"))
        .isInstanceOfSatisfying(
            OAuthException.class,
            e -> assertThat(e.errorCode()).isEqualTo(OAuthErrorCode.INVALID_TOKEN));
  }

  @Test
  void validTokenReturnsScopedClaims() {
    UUID userId = UUID.randomUUID();
    JwtVerifier verifier = mock(JwtVerifier.class);
    JWTClaimsSet claims =
        new JWTClaimsSet.Builder()
            .subject(userId.toString())
            .jwtID("jti-2")
            .claim("scope", "openid profile email")
            .build();
    when(verifier.verify(eq("good-token"), any(), any(), any())).thenReturn(claims);

    UserRepository userRepository = mock(UserRepository.class);
    when(userRepository.findById(userId))
        .thenReturn(
            Optional.of(
                new User(
                    userId, "alice", "alice@example.com", "hash", true, Instant.now(), Set.of())));

    UserInfoController controller =
        new UserInfoController(
            authenticator(verifier, mock(TokenRevocationStore.class)),
            new UserInfoService(),
            userRepository);

    var result = controller.userinfo("Bearer good-token");

    assertThat(result)
        .containsEntry("sub", userId.toString())
        .containsEntry("preferred_username", "alice")
        .containsEntry("email", "alice@example.com");
  }

  @Test
  void invalidSignatureBecomesInvalidTokenError() {
    JwtVerifier verifier = mock(JwtVerifier.class);
    when(verifier.verify(any(), any(), any(), any()))
        .thenThrow(new JwtVerificationException("bad signature"));

    UserInfoController controller =
        new UserInfoController(
            authenticator(verifier, mock(TokenRevocationStore.class)),
            new UserInfoService(),
            mock(UserRepository.class));

    assertThatThrownBy(() -> controller.userinfo("Bearer garbage"))
        .isInstanceOfSatisfying(
            OAuthException.class,
            e -> assertThat(e.errorCode()).isEqualTo(OAuthErrorCode.INVALID_TOKEN));
  }

  private static AccessTokenAuthenticator authenticator(
      JwtVerifier verifier, TokenRevocationStore revocationStore) {
    return new AccessTokenAuthenticator(verifier, revocationStore, "https://auth.test");
  }
}
