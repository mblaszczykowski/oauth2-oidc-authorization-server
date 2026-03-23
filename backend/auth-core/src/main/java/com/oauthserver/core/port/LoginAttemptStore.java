package com.oauthserver.core.port;

public interface LoginAttemptStore {
  void recordFailure(String username);

  boolean isLocked(String username);

  void reset(String username);
}
