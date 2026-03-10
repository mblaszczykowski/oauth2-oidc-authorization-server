package com.oauthserver.core.port;

import com.oauthserver.core.model.AuthorizationCode;

import java.util.Optional;

public interface AuthorizationCodeRepository {
    AuthorizationCode save(AuthorizationCode code);

    /**
     * Atomic exchange: {@code UPDATE ... SET used = true WHERE code_hash = ? AND used = false
     * RETURNING *} (ADR-0005). With two concurrent calls using the same code, exactly one
     * returns {@code Optional.of(...)} and the other {@code Optional.empty()} — this is the
     * only correct implementation of this method; a plain findByHash+update is NOT atomic.
     */
    Optional<AuthorizationCode> consumeByCodeHash(String codeHash);
}
