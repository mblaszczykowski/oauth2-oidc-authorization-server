package com.oauthserver.flows;

import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.port.AuthorizationCodeRepository;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/** Simulates the semantics of {@code UPDATE ... WHERE used = false RETURNING *} under a
 *  single lock — sufficient for single-threaded unit tests; real atomicity under concurrency
 *  is covered by integration tests against a real Postgres in auth-persistence. */
final class InMemoryAuthorizationCodeRepository implements AuthorizationCodeRepository {

    private final Map<String, AuthorizationCode> codes = new LinkedHashMap<>();

    @Override
    public synchronized AuthorizationCode save(AuthorizationCode code) {
        codes.put(code.codeHash(), code);
        return code;
    }

    @Override
    public synchronized Optional<AuthorizationCode> consumeByCodeHash(String codeHash) {
        // Note: unlike the real SQL implementation (WHERE expires_at > now()), this fake
        // deliberately does NOT check expiry — it has no access to the test's Clock, and code
        // TTL is covered by integration tests against a real Postgres in auth-persistence.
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
