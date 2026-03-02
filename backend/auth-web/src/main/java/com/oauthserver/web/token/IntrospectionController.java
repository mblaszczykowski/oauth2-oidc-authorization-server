package com.oauthserver.web.token;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.TokenRevocationStore;
import com.oauthserver.flows.ClientAuthenticator;
import com.oauthserver.jwt.JwtType;
import com.oauthserver.jwt.JwtVerificationException;
import com.oauthserver.jwt.JwtVerifier;
import com.oauthserver.web.security.ClientCredentials;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.Map;

/** RFC 7662 — resource server pyta, czy token jest ważny. Wołający uwierzytelnia się jak klient
 *  (ten sam mechanizm co /token) i może sondować WYŁĄCZNIE własne tokeny. */
@RestController
public class IntrospectionController {

    private static final Map<String, Object> INACTIVE = Map.of("active", false);

    private final ClientAuthenticator clientAuthenticator;
    private final JwtVerifier jwtVerifier;
    private final TokenRevocationStore revocationStore;
    private final String issuer;

    public IntrospectionController(ClientAuthenticator clientAuthenticator, JwtVerifier jwtVerifier,
                                    TokenRevocationStore revocationStore, @Value("${oauth.issuer}") String issuer) {
        this.clientAuthenticator = clientAuthenticator;
        this.jwtVerifier = jwtVerifier;
        this.revocationStore = revocationStore;
        this.issuer = issuer;
    }

    @PostMapping(value = "/token/introspect", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public Map<String, Object> introspect(@RequestParam("token") String token,
                                           @RequestParam(value = "client_id", required = false) String clientIdParam,
                                           @RequestParam(value = "client_secret", required = false) String clientSecretParam,
                                           @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
        ClientCredentials credentials = ClientCredentials.resolve(authorizationHeader, clientIdParam, clientSecretParam);
        Client caller = clientAuthenticator.authenticateConfidential(credentials.clientId(), credentials.clientSecret());

        try {
            JWTClaimsSet claims = jwtVerifier.verify(token, issuer, null, JwtType.ACCESS_TOKEN);

            // RFC 7662 §4: serwer decyduje, czy wołający jest uprawniony do sondowania TEGO
            // tokena. Bez tego dowolny zarejestrowany klient poznawał `sub` i scope cudzego
            // użytkownika. Ten sam kształt odpowiedzi co dla nieznanego tokena — zero oracle'a.
            if (!caller.clientId().equals(claims.getStringClaim("client_id"))) {
                return INACTIVE;
            }
            if (revocationStore.isRevoked(claims.getJWTID())) {
                return INACTIVE;
            }

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("active", true);
            result.put("scope", claims.getStringClaim("scope"));
            result.put("client_id", claims.getStringClaim("client_id"));
            result.put("token_type", "Bearer");
            result.put("sub", claims.getSubject());
            result.put("aud", claims.getAudience());
            result.put("iss", claims.getIssuer());
            result.put("exp", claims.getExpirationTime().toInstant().getEpochSecond());
            result.put("iat", claims.getIssueTime().toInstant().getEpochSecond());
            return result;
        } catch (JwtVerificationException | ParseException e) {
            return INACTIVE;
        }
    }
}
