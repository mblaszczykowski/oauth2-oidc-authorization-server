package com.oauthserver.web.token;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.User;
import com.oauthserver.core.port.UserRepository;
import com.oauthserver.core.util.Scopes;
import com.oauthserver.flows.TokenGrantStrategyFactory;
import com.oauthserver.flows.TokenRequest;
import com.oauthserver.flows.TokenResponse;
import com.oauthserver.jwt.SignedJwt;
import com.oauthserver.oidc.IdTokenService;
import com.oauthserver.web.security.ClientCredentials;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * POST /token — RFC 6749 §3.2. One endpoint, three grant types, strategy selected via
 * {@link TokenGrantStrategyFactory} (Factory pattern, ADR-0006). id_token is attached HERE,
 * not in auth-flows — see the comment on {@link TokenResponse}.
 */
@RestController
public class TokenController {

    private final TokenGrantStrategyFactory grantStrategyFactory;
    private final IdTokenService idTokenService;
    private final UserRepository userRepository;
    private final Clock clock;

    public TokenController(TokenGrantStrategyFactory grantStrategyFactory, IdTokenService idTokenService,
                            UserRepository userRepository, Clock clock) {
        this.grantStrategyFactory = grantStrategyFactory;
        this.idTokenService = idTokenService;
        this.userRepository = userRepository;
        this.clock = clock;
    }

    @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public Map<String, Object> token(@RequestParam Map<String, String> form,
                                      @RequestHeader(value = "Authorization", required = false) String authorizationHeader) {
        ClientCredentials credentials = ClientCredentials.resolve(authorizationHeader,
                form.get("client_id"), form.get("client_secret"));

        if (form.get("grant_type") == null) {
            throw new OAuthException(OAuthErrorCode.INVALID_REQUEST, "grant_type is required");
        }

        TokenRequest request = new TokenRequest(form.get("grant_type"), credentials.clientId(), credentials.clientSecret(),
                form.get("code"), form.get("redirect_uri"), form.get("code_verifier"),
                form.get("refresh_token"), form.get("device_code"), form.get("scope"));

        TokenResponse result = grantStrategyFactory.resolve(request.grantType()).issueTokens(request);
        return toJson(result);
    }

    private Map<String, Object> toJson(TokenResponse result) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", result.accessToken());
        body.put("token_type", "Bearer");
        body.put("expires_in", result.expiresInSeconds());
        if (result.refreshToken() != null) {
            body.put("refresh_token", result.refreshToken());
        }
        body.put("scope", Scopes.serialize(result.scope()));

        if (result.scope().contains("openid") && result.userId() != null) {
            User user = userRepository.findById(result.userId())
                    .orElseThrow(() -> new OAuthException(OAuthErrorCode.SERVER_ERROR, "User does not exist"));
            // result.authTime(), not clock.instant(): auth_time is the moment of
            // AUTHENTICATION (OIDC Core §2). Passing "now" made the claim carry zero
            // information, and with the refresh_token grant it kept jumping forward on every
            // refresh.
            SignedJwt idToken = idTokenService.issue(user, result.clientId(), result.nonce(),
                    result.authTime(), result.scope());
            body.put("id_token", idToken.compact());
        }
        return body;
    }
}
