package com.oauthserver.flows.device;

import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DevicePollDecision;
import com.oauthserver.core.port.DeviceAuthorizationStore;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Test stand-in for the Valkey adapter. The poll gate is modelled the way Redis models it — an
 * entry that EXPIRES after {@code interval} rather than a timestamp the reader compares — so a
 * test that passes here is testing the same rule the adapter enforces with {@code SET NX PX}.
 */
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
            byDeviceCodeHash.computeIfPresent(authorization.deviceCodeHash(),
                    (hash, stored) -> withLastPolledAt(stored, now));
            return new DevicePollDecision(false, authorization.interval());
        }

        Duration increased = authorization.interval().plusSeconds(5);
        byDeviceCodeHash.computeIfPresent(authorization.deviceCodeHash(),
                (hash, stored) -> withInterval(stored, increased));
        return new DevicePollDecision(true, increased);
    }

    /** The TTL the store was last asked to apply — lets a test pin that approving does not
     *  hand the device more time than its {@code expires_in} promised. */
    public Duration ttlOf(String deviceCodeHash) {
        return ttls.get(deviceCodeHash);
    }

    /** User codes are random by design, so a test asks what was minted instead of pretending
     *  to know it. */
    public String anyUserCode() {
        return byUserCode.keySet().iterator().next();
    }

    // DeviceAuthorization deliberately exposes only the two "with" methods the production code
    // needs; these two fields are written by the store itself, so the test double rebuilds the
    // record the way the Redis adapter rebuilds it out of a hash.

    private static DeviceAuthorization withLastPolledAt(DeviceAuthorization stored, Instant lastPolledAt) {
        return new DeviceAuthorization(stored.deviceCodeHash(), stored.userCode(), stored.clientId(),
                stored.requestedScope(), stored.status(), stored.userId(), stored.authenticatedAt(),
                stored.verificationHandle(), stored.interval(), lastPolledAt, stored.createdAt(),
                stored.expiresAt());
    }

    private static DeviceAuthorization withInterval(DeviceAuthorization stored, Duration interval) {
        return new DeviceAuthorization(stored.deviceCodeHash(), stored.userCode(), stored.clientId(),
                stored.requestedScope(), stored.status(), stored.userId(), stored.authenticatedAt(),
                stored.verificationHandle(), interval, stored.lastPolledAt(), stored.createdAt(),
                stored.expiresAt());
    }
}
