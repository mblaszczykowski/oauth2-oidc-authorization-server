package com.oauthserver.oidc;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** RFC 8414 (Authorization Server Metadata) + OIDC Discovery 1.0 — jeden dokument pełni obie
 *  role, tak jak w praktyce robi to większość realnych IdP-ów (plan.md §6.10). */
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
        doc.put("response_types_supported", List.of("code"));
        doc.put("grant_types_supported", List.of("authorization_code", "client_credentials", "refresh_token"));
        doc.put("subject_types_supported", List.of("public"));
        doc.put("id_token_signing_alg_values_supported", List.of("RS256", "ES256"));
        doc.put("code_challenge_methods_supported", List.of("S256"));
        doc.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic", "client_secret_post", "none"));
        doc.put("scopes_supported", List.of("openid", "profile", "email"));
        doc.put("claims_supported", List.of("sub", "iss", "aud", "exp", "iat", "auth_time",
                "preferred_username", "email", "email_verified"));
        return doc;
    }
}
