package com.oauthserver.web.discovery;

import com.oauthserver.jwt.JwksService;
import com.oauthserver.oidc.DiscoveryDocumentService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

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

    @GetMapping("/.well-known/openid-configuration")
    public Map<String, Object> discovery() {
        return discoveryDocumentService.document();
    }

    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
        return jwksService.currentJwkSet();
    }
}
