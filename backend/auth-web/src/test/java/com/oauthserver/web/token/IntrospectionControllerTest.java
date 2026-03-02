package com.oauthserver.web.token;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.flows.ClientAuthenticator;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.JwtVerificationException;
import com.oauthserver.jwt.JwtVerifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** RFC 7662. Ten endpoint też nie miał ŻADNEGO testu, mimo ✅ w README. */
class IntrospectionControllerTest {

    private static final Instant NOW = Instant.parse("2026-08-23T12:00:00Z");

    private ClientAuthenticator clientAuthenticator;
    private JwtVerifier jwtVerifier;
    private TokenRevocationStore revocationStore;
    private IntrospectionController controller;

    @BeforeEach
    void setUp() {
        clientAuthenticator = mock(ClientAuthenticator.class);
        jwtVerifier = mock(JwtVerifier.class);
        revocationStore = mock(TokenRevocationStore.class);
        controller = new IntrospectionController(clientAuthenticator, jwtVerifier, revocationStore, "https://auth.test");
    }

    private Client client(String clientId) {
        return new Client(clientId, "hash", "Test", true, Set.of("https://app.example.com/cb"),
                Set.of(GrantType.CLIENT_CREDENTIALS), Set.of("openid"),
                TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, NOW, NOW);
    }

    private JWTClaimsSet claimsFor(String clientId) {
        return new JWTClaimsSet.Builder()
                .subject("user-1").issuer("https://auth.test").jwtID("jti-1")
                .audience(clientId).claim("client_id", clientId).claim("scope", "openid profile")
                .issueTime(Date.from(NOW)).expirationTime(Date.from(NOW.plusSeconds(600)))
                .build();
    }

    @Test
    void describesTheCallersOwnToken() throws Exception {
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(client("owner"));
        when(jwtVerifier.verify(eq("tok"), any(), any(), eq(JwtType.ACCESS_TOKEN))).thenReturn(claimsFor("owner"));

        Map<String, Object> result = controller.introspect("tok", "owner", "secret", null);

        assertThat(result).containsEntry("active", true)
                .containsEntry("client_id", "owner")
                .containsEntry("scope", "openid profile")
                .containsEntry("sub", "user-1")
                .containsEntry("token_type", "Bearer");
    }

    @Test
    void reportsAnotherClientsTokenAsInactiveRatherThanDescribingIt() throws Exception {
        // RFC 7662 §4: bez tego dowolny zarejestrowany klient poznawał `sub` i scope cudzego
        // użytkownika. Odpowiedź jest identyczna jak dla nieznanego tokena — zero oracle'a.
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(client("snooper"));
        when(jwtVerifier.verify(eq("tok"), any(), any(), eq(JwtType.ACCESS_TOKEN))).thenReturn(claimsFor("owner"));

        Map<String, Object> result = controller.introspect("tok", "snooper", "secret", null);

        assertThat(result).isEqualTo(Map.of("active", false));
    }

    @Test
    void reportsARevokedTokenAsInactive() throws Exception {
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(client("owner"));
        when(jwtVerifier.verify(eq("tok"), any(), any(), eq(JwtType.ACCESS_TOKEN))).thenReturn(claimsFor("owner"));
        when(revocationStore.isRevoked("jti-1")).thenReturn(true);

        assertThat(controller.introspect("tok", "owner", "secret", null)).isEqualTo(Map.of("active", false));
    }

    @Test
    void reportsAnUnverifiableTokenAsInactive() throws Exception {
        when(clientAuthenticator.authenticateConfidential(any(), any())).thenReturn(client("owner"));
        when(jwtVerifier.verify(any(), any(), any(), any())).thenThrow(new JwtVerificationException("zły podpis"));

        assertThat(controller.introspect("garbage", "owner", "secret", null)).isEqualTo(Map.of("active", false));
    }
}
