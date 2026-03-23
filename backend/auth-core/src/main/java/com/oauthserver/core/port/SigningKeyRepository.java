package com.oauthserver.core.port;

import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface SigningKeyRepository {
  SigningKey save(SigningKey key);

  Optional<SigningKey> findByKid(String kid);

  Optional<SigningKey> findActiveSigningKey();

  List<SigningKey> findAllValidForVerification();

  void updateStatus(String kid, SigningKeyStatus status, Instant activeUntil);

  SigningKey rotateTo(SigningKey newActiveKey, Instant retiringUntil);
}
