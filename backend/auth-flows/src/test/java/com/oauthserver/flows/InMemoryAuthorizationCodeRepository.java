package com.oauthserver.flows;

import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.port.AuthorizationCodeRepository;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/** Symuluje semantykę {@code UPDATE ... WHERE used = false RETURNING *} pod jednym zamkiem —
 *  wystarczające dla testów jednostkowych pojedynczego wątku; prawdziwa atomowość pod
 *  współbieżnością jest testowana integracyjnie na realnym Postgresie w auth-persistence. */
final class InMemoryAuthorizationCodeRepository implements AuthorizationCodeRepository {

    private final Map<String, AuthorizationCode> codes = new LinkedHashMap<>();

    @Override
    public synchronized AuthorizationCode save(AuthorizationCode code) {
        codes.put(code.codeHash(), code);
        return code;
    }

    @Override
    public synchronized Optional<AuthorizationCode> consumeByCodeHash(String codeHash) {
        // Uwaga: w przeciwieństwie do prawdziwej implementacji SQL (WHERE expires_at > now()),
        // ta atrapa świadomie NIE sprawdza wygaśnięcia — nie ma dostępu do zegara testu (Clock),
        // a TTL kodu jest pokryte testami integracyjnymi na realnym Postgresie w auth-persistence.
        AuthorizationCode existing = codes.get(codeHash);
        if (existing == null || existing.used()) {
            return Optional.empty();
        }
        AuthorizationCode used = new AuthorizationCode(existing.id(), existing.codeHash(), existing.clientId(),
                existing.userId(), existing.redirectUri(), existing.scope(), existing.codeChallenge(),
                existing.codeChallengeMethod(), existing.nonce(), existing.authTime(), true, existing.expiresAt(), existing.createdAt());
        codes.put(codeHash, used);
        return Optional.of(existing);
    }
}
