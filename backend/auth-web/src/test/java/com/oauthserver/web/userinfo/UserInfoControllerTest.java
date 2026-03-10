package com.oauthserver.web.userinfo;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.jwt.JwtVerificationException;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.oidc.UserInfoService;
import com.oauthserver.jwt.DPoPProofValidator;
import com.oauthserver.web.security.AccessTokenAuthenticator;
import com.oauthserver.web.security.DPoPVerifier;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UserInfoControllerTest {

    @Test
    void missingAuthorizationHeaderIsRejected() {
        UserInfoController controller = new UserInfoController(authenticator(mock(JwtVerifier.class), mock(TokenRevocationStore.class)), new UserInfoService(), mock(UserRepository.class));

        assertThatThrownBy(() -> controller.userinfo(request(), null, null))
                .isInstanceOfSatisfying(OAuthException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(OAuthErrorCode.INVALID_TOKEN));
    }

    @Test
    void revokedTokenIsRejectedDespiteValidSignature() throws Exception {
        JwtVerifier verifier = mock(JwtVerifier.class);
        JWTClaimsSet claims = new JWTClaimsSet.Builder().subject(UUID.randomUUID().toString()).jwtID("jti-1").build();
        when(verifier.verify(eq("good-token"), any(), any(), any())).thenReturn(claims);

        TokenRevocationStore revocationStore = mock(TokenRevocationStore.class);
        when(revocationStore.isRevoked("jti-1")).thenReturn(true);

        UserInfoController controller = new UserInfoController(authenticator(verifier, revocationStore), new UserInfoService(), mock(UserRepository.class));

        assertThatThrownBy(() -> controller.userinfo(request(), "Bearer good-token", null))
                .isInstanceOfSatisfying(OAuthException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(OAuthErrorCode.INVALID_TOKEN));
    }

    @Test
    void validTokenReturnsScopedClaims() {
        UUID userId = UUID.randomUUID();
        JwtVerifier verifier = mock(JwtVerifier.class);
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(userId.toString()).jwtID("jti-2").claim("scope", "openid profile email").build();
        when(verifier.verify(eq("good-token"), any(), any(), any())).thenReturn(claims);

        UserRepository userRepository = mock(UserRepository.class);
        when(userRepository.findById(userId)).thenReturn(Optional.of(
                new User(userId, "alice", "alice@example.com", "hash", true, Instant.now(), Set.of())));

        UserInfoController controller = new UserInfoController(authenticator(verifier, mock(TokenRevocationStore.class)), new UserInfoService(), userRepository);

        var result = controller.userinfo(request(), "Bearer good-token", null);

        assertThat(result).containsEntry("sub", userId.toString())
                .containsEntry("preferred_username", "alice")
                .containsEntry("email", "alice@example.com");
    }

    @Test
    void invalidSignatureBecomesInvalidTokenError() {
        JwtVerifier verifier = mock(JwtVerifier.class);
        when(verifier.verify(any(), any(), any(), any())).thenThrow(new JwtVerificationException("bad signature"));

        UserInfoController controller = new UserInfoController(authenticator(verifier, mock(TokenRevocationStore.class)), new UserInfoService(), mock(UserRepository.class));

        assertThatThrownBy(() -> controller.userinfo(request(), "Bearer garbage", null))
                .isInstanceOfSatisfying(OAuthException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(OAuthErrorCode.INVALID_TOKEN));
    }

    /**
     * A verifier wired to a replay store that accepts everything: these tests are about the
     * controller's behaviour, and DPoP proof validation itself is covered in auth-jwt.
     */
    private static DPoPVerifier dpopVerifier() {
        return new DPoPVerifier(new DPoPProofValidator(Clock.systemUTC()), (jwtId, ttl) -> true,
                "https://auth.test");
    }

    /** Only consulted for a DPoP-bound token; an unbound one never reaches it. */
    private static HttpServletRequest request() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getMethod()).thenReturn("GET");
        return request;
    }

    private static AccessTokenAuthenticator authenticator(JwtVerifier verifier, TokenRevocationStore revocationStore) {
        return new AccessTokenAuthenticator(verifier, revocationStore, dpopVerifier(), "https://auth.test");
    }
}
