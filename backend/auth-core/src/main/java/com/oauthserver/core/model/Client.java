package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;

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
    Instant updatedAt) {

  public Client {
    if (allowedScopes.stream()
        .anyMatch(scope -> !com.oauthserver.core.util.Scopes.isValidToken(scope))) {
      throw new IllegalArgumentException("Invalid scope token");
    }
    redirectUris = Set.copyOf(redirectUris);
    allowedGrantTypes = Set.copyOf(allowedGrantTypes);
    allowedScopes = Set.copyOf(allowedScopes);
    if (!confidential && clientSecretHash != null) {
      throw new IllegalArgumentException("A public client cannot have a client_secret");
    }
    if (confidential
        && clientSecretHash == null
        && tokenEndpointAuthMethod != TokenEndpointAuthMethod.NONE) {
      throw new IllegalArgumentException("A confidential client must have a client_secret_hash");
    }
  }

  public boolean supportsGrantType(GrantType grantType) {
    return allowedGrantTypes.contains(grantType);
  }

  public boolean hasExactRedirectUri(String candidate) {
    return redirectUris.contains(candidate);
  }

  public boolean allowsAllScopes(Set<String> requestedScopes) {
    return allowedScopes.containsAll(requestedScopes);
  }
}
