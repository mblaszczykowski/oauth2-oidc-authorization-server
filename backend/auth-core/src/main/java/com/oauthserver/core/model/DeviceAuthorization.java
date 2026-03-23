package com.oauthserver.core.model;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Set;
import java.util.UUID;

public record DeviceAuthorization(
    String deviceCodeHash,
    String userCode,
    String clientId,
    Set<String> requestedScope,
    DeviceAuthorizationStatus status,
    UUID userId,
    Instant authenticatedAt,
    String verificationHandle,
    Duration interval,
    Instant lastPolledAt,
    Instant createdAt,
    Instant expiresAt) {

  public DeviceAuthorization {
    requestedScope = Set.copyOf(requestedScope);

    interval = interval.truncatedTo(ChronoUnit.SECONDS);
  }

  public boolean isAuthenticated() {
    return userId != null;
  }

  public boolean isExpired(Instant now) {
    return !expiresAt.isAfter(now);
  }

  public DeviceAuthorization withAuthenticatedUser(
      UUID authenticatedUserId, Instant authenticatedInstant, String handle) {
    return new DeviceAuthorization(
        deviceCodeHash,
        userCode,
        clientId,
        requestedScope,
        status,
        authenticatedUserId,
        authenticatedInstant,
        handle,
        interval,
        lastPolledAt,
        createdAt,
        expiresAt);
  }

  public DeviceAuthorization withStatus(DeviceAuthorizationStatus newStatus) {
    return new DeviceAuthorization(
        deviceCodeHash,
        userCode,
        clientId,
        requestedScope,
        newStatus,
        userId,
        authenticatedAt,
        verificationHandle,
        interval,
        lastPolledAt,
        createdAt,
        expiresAt);
  }
}
