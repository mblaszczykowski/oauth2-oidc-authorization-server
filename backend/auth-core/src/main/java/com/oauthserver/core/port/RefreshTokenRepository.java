package com.oauthserver.core.port;

import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository {

  RefreshToken save(RefreshToken token);

  Optional<RefreshToken> findByTokenHashForUpdate(String tokenHash);

  Optional<RefreshToken> findByTokenHash(String tokenHash);

  void markRevoked(UUID tokenId, RevocationReason reason);

  int revokeIndependently(UUID tokenId, RevocationReason reason);

  int revokeFamily(UUID familyId, RevocationReason reason);

  default int revokeFamilyInCurrentTransaction(UUID familyId, RevocationReason reason) {
    return revokeFamily(familyId, reason);
  }
}
