package com.oauthserver.web.discovery;

import com.oauthserver.jwt.JwksService;
import com.oauthserver.oidc.DiscoveryDocumentService;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.Map;

/** RFC 8414 + OIDC Discovery — the only two endpoints that are public by definition (no client
 *  knows the issuer/keys yet before querying them). */
@RestController
public class DiscoveryController {

    private final DiscoveryDocumentService discoveryDocumentService;
    private final JwksService jwksService;

    public DiscoveryController(DiscoveryDocumentService discoveryDocumentService, JwksService jwksService) {
        this.discoveryDocumentService = discoveryDocumentService;
        this.jwksService = jwksService;
    }

    /** Both paths serve the same document: RFC 8414 §3 registers
     *  /.well-known/oauth-authorization-server, and a pure-OAuth client looking for metadata
     *  there shouldn't get a 404 just because it isn't asking the OIDC path. */
    @GetMapping({"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"})
    public ResponseEntity<Map<String, Object>> discovery() {
        return cacheable(discoveryDocumentService.document());
    }

    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        return cacheable(jwksService.currentJwkSet());
    }

    /**
     * An explicit Cache-Control overrides Spring Security's default {@code no-store}. For
     * tokens no-store is correct, but for JWKS it meant EVERY resource server fetched the key
     * set on every single verification. The rotation overlap window is 24h, so 5 minutes of
     * caching is safe with a very large margin.
     */
    private <T> ResponseEntity<T> cacheable(T body) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)).cachePublic())
                .body(body);
    }
}
