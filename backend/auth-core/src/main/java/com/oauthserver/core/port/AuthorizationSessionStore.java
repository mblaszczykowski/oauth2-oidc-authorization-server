package com.oauthserver.core.port;

import com.oauthserver.core.model.AuthorizationSession;
import java.time.Duration;
import java.util.Optional;

public interface AuthorizationSessionStore {
  void save(AuthorizationSession session, Duration ttl);

  Optional<AuthorizationSession> findById(String id);

  void deleteById(String id);
}
