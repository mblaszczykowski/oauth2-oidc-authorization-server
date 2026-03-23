package com.oauthserver.web.view;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

public final class RedirectResponses {

  private RedirectResponses() {}

  public static ResponseEntity<Void> authorizationResponse(
      String issuer, String baseUri, Map<String, String> params) {
    Map<String, String> stamped = new LinkedHashMap<>(params);
    stamped.put("iss", issuer);
    return found(baseUri, stamped);
  }

  public static ResponseEntity<Void> authorizationResponse(
      String issuer, String baseUri, String name1, String value1, String name2, String value2) {
    Map<String, String> params = new LinkedHashMap<>();
    params.put(name1, value1);
    params.put(name2, value2);
    return authorizationResponse(issuer, baseUri, params);
  }

  public static ResponseEntity<Void> found(String baseUri, Map<String, String> params) {
    UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(baseUri);
    params.forEach(
        (name, value) -> {
          if (value != null) {
            builder.queryParam(name, UriUtils.encode(value, StandardCharsets.UTF_8));
          }
        });
    URI location = builder.build(true).toUri();
    return ResponseEntity.status(HttpStatus.FOUND).location(location).build();
  }
}
