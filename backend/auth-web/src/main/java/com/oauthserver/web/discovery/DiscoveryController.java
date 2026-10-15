package com.oauthserver.web.discovery;

import com.oauthserver.jwt.JwksService;
import com.oauthserver.oidc.DiscoveryDocumentService;
import java.time.Duration;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DiscoveryController {

  private final DiscoveryDocumentService discoveryDocumentService;
  private final JwksService jwksService;

  public DiscoveryController(
      DiscoveryDocumentService discoveryDocumentService, JwksService jwksService) {
    this.discoveryDocumentService = discoveryDocumentService;
    this.jwksService = jwksService;
  }

  @GetMapping({"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"})
  public ResponseEntity<Map<String, Object>> discovery() {
    return cacheable(discoveryDocumentService.document());
  }

  @GetMapping("/.well-known/jwks.json")
  public ResponseEntity<Map<String, Object>> jwks() {
    return ResponseEntity.ok()
        .cacheControl(CacheControl.noCache())
        .body(jwksService.currentJwkSet());
  }

  private <T> ResponseEntity<T> cacheable(T body) {
    return ResponseEntity.ok()
        .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)).cachePublic())
        .body(body);
  }
}
