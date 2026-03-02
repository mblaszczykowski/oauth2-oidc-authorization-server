package com.oauthserver.core.port;

import com.oauthserver.core.model.AuthorizationCode;

import java.util.Optional;

public interface AuthorizationCodeRepository {
    AuthorizationCode save(AuthorizationCode code);

    /**
     * Atomowa wymiana: {@code UPDATE ... SET used = true WHERE code_hash = ? AND used = false
     * RETURNING *} (plan.md §6.3). Przy dwóch równoległych wywołaniach z tym samym kodem
     * dokładnie jedno zwróci {@code Optional.of(...)}, drugie {@code Optional.empty()} —
     * to jedyna poprawna implementacja tej metody, zwykły findByHash+update NIE jest atomowy.
     */
    Optional<AuthorizationCode> consumeByCodeHash(String codeHash);
}
