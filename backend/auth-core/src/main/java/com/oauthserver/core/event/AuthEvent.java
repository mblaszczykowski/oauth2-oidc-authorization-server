package com.oauthserver.core.event;

import java.time.Instant;
import java.util.UUID;

/**
 * Observer pattern (plan.md §4): każdy flow emituje zdarzenie zamiast wołać bezpośrednio
 * audyt/SSE. Dwaj niezależni słuchacze (audyt w Postgresie, broadcast po SSE do admin
 * dashboardu) reagują na to samo zdarzenie bez wzajemnej wiedzy o sobie.
 */
public sealed interface AuthEvent {

    Instant at();

    record TokenIssued(String clientId, String userId, String jti, String grantType, Instant at) implements AuthEvent {
    }

    record TokenRevoked(String clientId, String userId, String tokenType, String reason, Instant at) implements AuthEvent {
    }

    record ReuseDetected(String clientId, String userId, UUID familyId, Instant at) implements AuthEvent {
    }

    record LoginFailed(String username, Instant at) implements AuthEvent {
    }

    record LoginSucceeded(String username, UUID userId, Instant at) implements AuthEvent {
    }

    record ConsentGranted(String clientId, UUID userId, Instant at) implements AuthEvent {
    }

    record KeyRotated(String newKid, String previousKid, Instant at) implements AuthEvent {
    }
}
