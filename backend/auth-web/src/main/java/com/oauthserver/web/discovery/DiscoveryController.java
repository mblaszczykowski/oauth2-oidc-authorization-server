package com.oauthserver.web.discovery;

import com.oauthserver.jwt.JwksService;
import com.oauthserver.oidc.DiscoveryDocumentService;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.Map;

/** RFC 8414 + OIDC Discovery — jedyne dwa endpointy publiczne z definicji (żaden klient
 *  nie zna jeszcze issuera/kluczy przed ich odpytaniem). */
@RestController
public class DiscoveryController {

    private final DiscoveryDocumentService discoveryDocumentService;
    private final JwksService jwksService;

    public DiscoveryController(DiscoveryDocumentService discoveryDocumentService, JwksService jwksService) {
        this.discoveryDocumentService = discoveryDocumentService;
        this.jwksService = jwksService;
    }

    /** RFC 8414 §3 rejestruje ścieżkę /.well-known/oauth-authorization-server; czysto-OAuth
     *  klient szukający tam metadanych dostawał wcześniej 404, mimo że dokument jest ten sam. */
    @GetMapping({"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"})
    public ResponseEntity<Map<String, Object>> discovery() {
        return cacheable(discoveryDocumentService.document());
    }

    @GetMapping("/.well-known/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        return cacheable(jwksService.currentJwkSet());
    }

    /**
     * Jawny Cache-Control nadpisuje domyślne {@code no-store} Spring Security. Dla tokenów
     * no-store jest poprawne, ale dla JWKS oznaczało, że KAŻDY resource server pobiera zestaw
     * kluczy przy każdej weryfikacji. Okno overlapu rotacji to 24h, więc 5 minut cache jest
     * bezpieczne z bardzo dużym zapasem.
     */
    private <T> ResponseEntity<T> cacheable(T body) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)).cachePublic())
                .body(body);
    }
}
