package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;

/**
 * A registered OAuth client. {@code clientSecretHash} is {@code null} for public clients
 * (SPA/mobile) — those always rely on PKCE instead of a secret, which couldn't be stored
 * safely on the client side anyway.
 */
public record Client(
        String clientId,
        String clientSecretHash,
        String name,
        boolean confidential,
        Set<String> redirectUris,
        Set<GrantType> allowedGrantTypes,
        Set<String> allowedScopes,
        TokenEndpointAuthMethod tokenEndpointAuthMethod,
        Instant createdAt,
        Instant updatedAt
) {

    public Client {
        redirectUris = Set.copyOf(redirectUris);
        allowedGrantTypes = Set.copyOf(allowedGrantTypes);
        allowedScopes = Set.copyOf(allowedScopes);
        if (!confidential && clientSecretHash != null) {
            throw new IllegalArgumentException("A public client cannot have a client_secret");
        }
        if (confidential && clientSecretHash == null && tokenEndpointAuthMethod != TokenEndpointAuthMethod.NONE) {
            throw new IllegalArgumentException("A confidential client must have a client_secret_hash");
        }
    }

    public boolean supportsGrantType(GrantType grantType) {
        return allowedGrantTypes.contains(grantType);
    }

    /** Exact string-to-string match, with no path normalization or prefix/wildcard matching —
     *  see ADR-0004, this is the open redirect defense. */
    public boolean hasExactRedirectUri(String candidate) {
        return redirectUris.contains(candidate);
    }

    public boolean allowsAllScopes(Set<String> requestedScopes) {
        return allowedScopes.containsAll(requestedScopes);
    }
}
