package com.oauthserver.jwt;

import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;
import com.oauthserver.core.port.SigningKeyRepository;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

final public class InMemorySigningKeyRepository implements SigningKeyRepository {

    private final Map<String, SigningKey> keys = new LinkedHashMap<>();

    @Override
    public SigningKey save(SigningKey key) {
        keys.put(key.kid(), key);
        return key;
    }

    @Override
    public Optional<SigningKey> findByKid(String kid) {
        return Optional.ofNullable(keys.get(kid));
    }

    @Override
    public Optional<SigningKey> findActiveSigningKey() {
        return keys.values().stream().filter(SigningKey::isValidForSigning).findFirst();
    }

    @Override
    public List<SigningKey> findAllValidForVerification() {
        return keys.values().stream().filter(SigningKey::isValidForVerification).toList();
    }

    @Override
    public void updateStatus(String kid, SigningKeyStatus status, Instant activeUntil) {
        SigningKey existing = keys.get(kid);
        keys.put(kid, new SigningKey(existing.kid(), existing.algorithm(), existing.publicKeyJwk(),
                existing.privateKeyEncrypted(), status, existing.activeFrom(), activeUntil, existing.createdAt()));
    }

    /** For negative-path tests: simulates a key the server no longer knows about. */
    public void clear() {
        keys.clear();
    }

    @Override
    public SigningKey rotateTo(SigningKey newActiveKey, java.time.Instant retiringUntil) {
        findActiveSigningKey().ifPresent(previous ->
                updateStatus(previous.kid(), SigningKeyStatus.RETIRING, retiringUntil));
        return save(newActiveKey);
    }
}
