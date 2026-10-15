package com.oauthserver.core.port;

import com.oauthserver.core.model.DeviceAuthorization;
import com.oauthserver.core.model.DevicePollDecision;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

public interface DeviceAuthorizationStore {

  boolean create(DeviceAuthorization authorization, Duration ttl);

  void update(DeviceAuthorization authorization, Duration ttl);

  boolean compareAndSet(DeviceAuthorization expected, DeviceAuthorization updated, Duration ttl);

  Optional<DeviceAuthorization> findByDeviceCodeHash(String deviceCodeHash);

  Optional<DeviceAuthorization> findByUserCode(String userCode);

  Optional<DeviceAuthorization> consume(String deviceCodeHash);

  DevicePollDecision registerPoll(DeviceAuthorization authorization, Instant now);
}
