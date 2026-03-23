package com.oauthserver.core.port;

import com.oauthserver.core.model.AuthorizationCode;
import java.util.Optional;

public interface AuthorizationCodeRepository {
  AuthorizationCode save(AuthorizationCode code);

  Optional<AuthorizationCode> consumeByCodeHash(String codeHash);
}
