package com.oauthserver.core.event;

import java.time.Instant;
import java.util.UUID;

/**
 * Observer pattern (ADR-0006): every flow emits an event instead of calling audit/SSE
 * directly. Three independent listeners (Postgres audit log, SSE broadcast to the admin
 * dashboard, security log) react to the same event with no knowledge of each other.
 */
public sealed interface AuthEvent {

    Instant at();

    /**
     * The canonical wire name. Defined HERE, because previously every consumer derived its
     * own: SSE emitted {@code TOKEN_ISSUED}, while the audit adapter stored
     * {@code getClass().getSimpleName()}, i.e. {@code TokenIssued}. The same event therefore
     * had two different names, and the dashboard showed "Token issued" (live panel) right
     * next to "TokenIssued" (audit table).
     */
    String type();

    /** The client this event concerns — {@code null} for events not tied to a client. */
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

    /**
     * A RETIRING key's overlap window elapsed and it moved to RETIRED — distinct from
     * {@link KeyRotated} (no new key was created here, an old one just aged out of JWKS).
     * Listeners must not conflate the two: a retirement is not a rotation.
     */
    record KeyRetired(String kid, Instant at) implements AuthEvent {
        @Override
        public String type() {
            return "KEY_RETIRED";
        }
    }
}
