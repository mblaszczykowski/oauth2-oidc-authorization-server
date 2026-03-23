package com.oauthserver.core.event;

import java.time.Instant;
import java.util.UUID;

public sealed interface AuthEvent {

  Instant at();

  String type();

  default String clientId() {
    return null;
  }

  record TokenIssued(String clientId, String userId, String jti, String grantType, Instant at)
      implements AuthEvent {
    @Override
    public String type() {
      return "TOKEN_ISSUED";
    }
  }

  record TokenRevoked(String clientId, String userId, String tokenType, String reason, Instant at)
      implements AuthEvent {
    @Override
    public String type() {
      return "TOKEN_REVOKED";
    }
  }

  record ReuseDetected(String clientId, String userId, UUID familyId, Instant at)
      implements AuthEvent {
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

  record KeyRetired(String kid, Instant at) implements AuthEvent {
    @Override
    public String type() {
      return "KEY_RETIRED";
    }
  }
}
