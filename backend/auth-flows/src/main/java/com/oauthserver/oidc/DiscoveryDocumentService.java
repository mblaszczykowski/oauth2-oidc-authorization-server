package com.oauthserver.oidc;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class DiscoveryDocumentService {

  private final String issuer;

  public DiscoveryDocumentService(String issuer) {
    this.issuer = issuer;
  }

  public Map<String, Object> document() {
    Map<String, Object> doc = new LinkedHashMap<>();
    doc.put("issuer", issuer);
    doc.put("authorization_endpoint", issuer + "/authorize");
    doc.put("token_endpoint", issuer + "/token");
    doc.put("userinfo_endpoint", issuer + "/userinfo");
    doc.put("jwks_uri", issuer + "/.well-known/jwks.json");
    doc.put("revocation_endpoint", issuer + "/token/revoke");
    doc.put("introspection_endpoint", issuer + "/token/introspect");
    doc.put("device_authorization_endpoint", issuer + "/device_authorization");
    doc.put("response_types_supported", List.of("code"));
    doc.put(
        "grant_types_supported",
        List.of(
            "authorization_code",
            "client_credentials",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code"));
    doc.put("subject_types_supported", List.of("public"));
    doc.put("id_token_signing_alg_values_supported", List.of("RS256"));
    doc.put("code_challenge_methods_supported", List.of("S256"));
    doc.put(
        "token_endpoint_auth_methods_supported",
        List.of("client_secret_basic", "client_secret_post", "none"));

    doc.put(
        "introspection_endpoint_auth_methods_supported",
        List.of("client_secret_basic", "client_secret_post"));
    doc.put(
        "revocation_endpoint_auth_methods_supported",
        List.of("client_secret_basic", "client_secret_post"));

    doc.put("authorization_response_iss_parameter_supported", true);
    doc.put("scopes_supported", List.of("openid", "profile", "email", "admin"));
    doc.put(
        "claims_supported",
        List.of(
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "preferred_username",
            "email",
            "email_verified"));
    return doc;
  }
}
