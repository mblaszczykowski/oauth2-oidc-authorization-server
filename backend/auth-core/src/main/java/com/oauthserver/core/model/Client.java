package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;

/**
 * Zarejestrowany klient OAuth. {@code clientSecretHash} jest {@code null} dla public clients
 * (SPA/mobile) — te zawsze polegają na PKCE zamiast sekretu, którego i tak nie dałoby się
 * bezpiecznie przechować po stronie klienta.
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
            throw new IllegalArgumentException("Public client nie może mieć client_secret");
        }
        if (confidential && clientSecretHash == null && tokenEndpointAuthMethod != TokenEndpointAuthMethod.NONE) {
            throw new IllegalArgumentException("Confidential client musi mieć client_secret_hash");
        }
    }

    public boolean supportsGrantType(GrantType grantType) {
        return allowedGrantTypes.contains(grantType);
    }

    /** Dokładne dopasowanie string-to-string, bez normalizacji ścieżki ani prefix/wildcard match —
     *  patrz ADR-0004 / plan.md §6.2, to jest obrona przed open redirect. */
    public boolean hasExactRedirectUri(String candidate) {
        return redirectUris.contains(candidate);
    }

    public boolean allowsAllScopes(Set<String> requestedScopes) {
        return allowedScopes.containsAll(requestedScopes);
    }
}
