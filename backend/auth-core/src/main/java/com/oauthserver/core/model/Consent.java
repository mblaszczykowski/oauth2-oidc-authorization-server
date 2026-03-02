package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/** Zapamiętana zgoda usera na scope'y dla danego klienta — pozwala pominąć ekran consent
 *  przy powrocie (plan.md §3), dopóki nie minie {@code expiresAt} albo klient nie zażąda
 *  szerszego zakresu niż poprzednio zaakceptowany. */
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
