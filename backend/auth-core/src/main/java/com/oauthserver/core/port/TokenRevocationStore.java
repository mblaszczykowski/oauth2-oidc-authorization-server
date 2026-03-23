package com.oauthserver.core.port;

import java.time.Duration;

public interface TokenRevocationStore {
  void revoke(String jti, Duration ttl);

  boolean isRevoked(String jti);
}
