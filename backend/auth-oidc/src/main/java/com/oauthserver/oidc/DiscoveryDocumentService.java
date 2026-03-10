package com.oauthserver.oidc;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** RFC 8414 (Authorization Server Metadata) + OIDC Discovery 1.0 — one document serves both
 *  roles, the same way most real-world IdPs do in practice (ADR-0004). */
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
        doc.put("pushed_authorization_request_endpoint", issuer + "/par");
        doc.put("device_authorization_endpoint", issuer + "/device_authorization");
        doc.put("response_types_supported", List.of("code"));
        doc.put("grant_types_supported", List.of("authorization_code", "client_credentials", "refresh_token",
                "urn:ietf:params:oauth:grant-type:device_code"));
        doc.put("subject_types_supported", List.of("public"));
        doc.put("id_token_signing_alg_values_supported", List.of("RS256", "ES256"));
        doc.put("code_challenge_methods_supported", List.of("S256"));
        doc.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic", "client_secret_post", "none"));
        // Stated explicitly rather than left to RFC 8414 §2's "defaults to the token endpoint's
        // list": /token/introspect and /token/revoke deliberately reject public clients, because
        // a public client's client_id is not a secret and would let anyone probe or destroy
        // another client's tokens (RFC 7009 §2.1, RFC 7662 §4). Without these two entries a
        // conformance suite would reasonably assume "none" works there too.
        doc.put("introspection_endpoint_auth_methods_supported", List.of("client_secret_basic", "client_secret_post"));
        doc.put("revocation_endpoint_auth_methods_supported", List.of("client_secret_basic", "client_secret_post"));
        // RFC 9207 — every authorization response carries iss, so clients can detect a mix-up.
        doc.put("authorization_response_iss_parameter_supported", true);
        // RFC 9126 — PAR is offered but not mandated; the front-channel request still works.
        doc.put("require_pushed_authorization_requests", false);
        // RFC 9449 §5.1 — the algorithms a DPoP proof may be signed with. Symmetric algorithms
        // are absent deliberately: the proof is verified with a key the CLIENT supplies.
        doc.put("dpop_signing_alg_values_supported", List.of("RS256", "PS256", "ES256"));
        doc.put("scopes_supported", List.of("openid", "profile", "email", "admin"));
        doc.put("claims_supported", List.of("sub", "iss", "aud", "exp", "iat", "auth_time", "nonce",
                "preferred_username", "email", "email_verified"));
        return doc;
    }
}
