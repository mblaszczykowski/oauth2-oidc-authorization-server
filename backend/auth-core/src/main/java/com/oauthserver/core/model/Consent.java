package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/** A remembered user consent to a set of scopes for a given client — lets a returning user
 *  skip the consent screen, until {@code expiresAt} passes or the client requests a
 *  broader scope than was previously accepted. */
public record Consent(
        UUID id,
        UUID userId,
        String clientId,
        Set<String> scope,
        Instant grantedAt,
        Instant expiresAt
) {

    public Consent {
        scope = Set.copyOf(scope);
    }

    public boolean covers(Set<String> requestedScope, Instant now) {
        return now.isBefore(expiresAt) && scope.containsAll(requestedScope);
    }
}
