package com.oauthserver.flows.device;

import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DevicePollDecision;
import com.oauthserver.core.port.DeviceAuthorizationStore;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

public final class InMemoryDeviceAuthorizationStore implements DeviceAuthorizationStore {

  private final Map<String, DeviceAuthorization> byDeviceCodeHash = new LinkedHashMap<>();
  private final Map<String, String> byUserCode = new LinkedHashMap<>();
  private final Map<String, Instant> pollGates = new LinkedHashMap<>();
  private final Map<String, Duration> ttls = new LinkedHashMap<>();

  @Override
  public boolean create(DeviceAuthorization authorization, Duration ttl) {
    if (byUserCode.containsKey(authorization.userCode())) {
      return false;
    }
    byUserCode.put(authorization.userCode(), authorization.deviceCodeHash());
    byDeviceCodeHash.put(authorization.deviceCodeHash(), authorization);
    ttls.put(authorization.deviceCodeHash(), ttl);
    return true;
  }

  @Override
  public void update(DeviceAuthorization authorization, Duration ttl) {
    byUserCode.put(authorization.userCode(), authorization.deviceCodeHash());
    byDeviceCodeHash.put(authorization.deviceCodeHash(), authorization);
    ttls.put(authorization.deviceCodeHash(), ttl);
  }

  @Override
  public synchronized boolean compareAndSet(
      DeviceAuthorization expected, DeviceAuthorization updated, Duration ttl) {
    DeviceAuthorization current = byDeviceCodeHash.get(expected.deviceCodeHash());
    if (current == null
        || current.status() != com.oauthserver.core.model.DeviceAuthorizationStatus.PENDING
        || !java.util.Objects.equals(current.userId(), expected.userId())
        || !java.util.Objects.equals(current.verificationHandle(), expected.verificationHandle())) {
      return false;
    }
    DeviceAuthorization merged =
        new DeviceAuthorization(
            current.deviceCodeHash(),
            current.userCode(),
            current.clientId(),
            current.requestedScope(),
            updated.status(),
            updated.userId(),
            updated.authenticatedAt(),
            updated.verificationHandle(),
            current.interval(),
            current.lastPolledAt(),
            current.createdAt(),
            current.expiresAt());
    update(merged, ttl);
    return true;
  }

  @Override
  public Optional<DeviceAuthorization> findByDeviceCodeHash(String deviceCodeHash) {
    return Optional.ofNullable(byDeviceCodeHash.get(deviceCodeHash));
  }

  @Override
  public Optional<DeviceAuthorization> findByUserCode(String userCode) {
    String deviceCodeHash = byUserCode.get(userCode);
    return deviceCodeHash == null ? Optional.empty() : findByDeviceCodeHash(deviceCodeHash);
  }

  @Override
  public Optional<DeviceAuthorization> consume(String deviceCodeHash) {
    return Optional.ofNullable(byDeviceCodeHash.remove(deviceCodeHash));
  }

  @Override
  public DevicePollDecision registerPoll(DeviceAuthorization authorization, Instant now) {
    Instant openAgainAt = pollGates.get(authorization.deviceCodeHash());
    if (openAgainAt == null || !openAgainAt.isAfter(now)) {
      pollGates.put(authorization.deviceCodeHash(), now.plus(authorization.interval()));
      byDeviceCodeHash.computeIfPresent(
          authorization.deviceCodeHash(), (hash, stored) -> withLastPolledAt(stored, now));
      return new DevicePollDecision(false, authorization.interval());
    }

    Duration increased = authorization.interval().plusSeconds(5);
    pollGates.put(authorization.deviceCodeHash(), now.plus(increased));
    byDeviceCodeHash.computeIfPresent(
        authorization.deviceCodeHash(), (hash, stored) -> withInterval(stored, increased));
    return new DevicePollDecision(true, increased);
  }

  public Duration ttlOf(String deviceCodeHash) {
    return ttls.get(deviceCodeHash);
  }

  public String anyUserCode() {
    return byUserCode.keySet().iterator().next();
  }

  private static DeviceAuthorization withLastPolledAt(
      DeviceAuthorization stored, Instant lastPolledAt) {
    return new DeviceAuthorization(
        stored.deviceCodeHash(),
        stored.userCode(),
        stored.clientId(),
        stored.requestedScope(),
        stored.status(),
        stored.userId(),
        stored.authenticatedAt(),
        stored.verificationHandle(),
        stored.interval(),
        lastPolledAt,
        stored.createdAt(),
        stored.expiresAt());
  }

  private static DeviceAuthorization withInterval(DeviceAuthorization stored, Duration interval) {
    return new DeviceAuthorization(
        stored.deviceCodeHash(),
        stored.userCode(),
        stored.clientId(),
        stored.requestedScope(),
        stored.status(),
        stored.userId(),
        stored.authenticatedAt(),
        stored.verificationHandle(),
        interval,
        stored.lastPolledAt(),
        stored.createdAt(),
        stored.expiresAt());
  }
}
