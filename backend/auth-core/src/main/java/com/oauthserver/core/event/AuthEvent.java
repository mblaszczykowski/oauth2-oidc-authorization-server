package com.oauthserver.core.event;

import java.time.Instant;
import java.util.UUID;

/**
 * Observer pattern (plan.md §4): każdy flow emituje zdarzenie zamiast wołać bezpośrednio
 * audyt/SSE. Trzej niezależni słuchacze (audyt w Postgresie, broadcast po SSE do admin
 * dashboardu, log bezpieczeństwa) reagują na to samo zdarzenie bez wzajemnej wiedzy o sobie.
 */
public sealed interface AuthEvent {

    Instant at();

    /**
     * Kanoniczna nazwa na drucie. Definiowana TUTAJ, bo wcześniej każdy konsument wyprowadzał
     * ją sobie sam: SSE emitowało {@code TOKEN_ISSUED}, a adapter audytu zapisywał
     * {@code getClass().getSimpleName()}, czyli {@code TokenIssued}. Ten sam event miał więc
     * dwie różne nazwy i dashboard pokazywał obok siebie "Token wydany" (panel live) i
     * "TokenIssued" (tabela audytu).
     */
    String type();

    /** Klient, którego dotyczy zdarzenie — {@code null} dla zdarzeń nie związanych z klientem. */
    default String clientId() {
        return null;
    }

    record TokenIssued(String clientId, String userId, String jti, String grantType, Instant at) implements AuthEvent {
        @Override
        public String type() {
            return "TOKEN_ISSUED";
        }
    }

    record TokenRevoked(String clientId, String userId, String tokenType, String reason, Instant at) implements AuthEvent {
        @Override
        public String type() {
            return "TOKEN_REVOKED";
        }
    }

    record ReuseDetected(String clientId, String userId, UUID familyId, Instant at) implements AuthEvent {
        @Override
        public String type() {
            return "REUSE_DETECTED";
        }
    }

    record LoginFailed(String username, Instant at) implements AuthEvent {
        @Override
        public String type() {
            return "LOGIN_FAILED";
        }
    }

    record LoginSucceeded(String username, UUID userId, Instant at) implements AuthEvent {
        @Override
        public String type() {
            return "LOGIN_SUCCEEDED";
        }
    }

    record ConsentGranted(String clientId, UUID userId, Instant at) implements AuthEvent {
        @Override
        public String type() {
            return "CONSENT_GRANTED";
        }
    }

    record KeyRotated(String newKid, String previousKid, Instant at) implements AuthEvent {
        @Override
        public String type() {
            return "KEY_ROTATED";
        }
    }
}
