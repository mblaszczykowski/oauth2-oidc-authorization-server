package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.core.model.SigningKey;
import com.oauthserver.core.model.SigningKeyStatus;
import com.oauthserver.core.port.SigningKeyRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Component
public class SigningKeyRepositoryAdapter implements SigningKeyRepository {

    private final SigningKeyJpaRepository jpaRepository;

    public SigningKeyRepositoryAdapter(SigningKeyJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public SigningKey save(SigningKey key) {
        SigningKeyEntity entity = new SigningKeyEntity(key.kid(), key.algorithm().name(), key.publicKeyJwk(),
                key.privateKeyEncrypted(), key.status().name(), key.activeFrom(), key.activeUntil(), key.createdAt());
        return toDomain(jpaRepository.save(entity));
    }

    @Override
    public Optional<SigningKey> findByKid(String kid) {
        return jpaRepository.findById(kid).map(SigningKeyRepositoryAdapter::toDomain);
    }

    @Override
    public Optional<SigningKey> findActiveSigningKey() {
        return jpaRepository.findFirstByStatusOrderByActiveFromDesc(SigningKeyStatus.ACTIVE.name())
                .map(SigningKeyRepositoryAdapter::toDomain);
    }

    @Override
    public List<SigningKey> findAllValidForVerification() {
        return jpaRepository.findByStatusIn(List.of(SigningKeyStatus.ACTIVE.name(), SigningKeyStatus.RETIRING.name()))
                .stream().map(SigningKeyRepositoryAdapter::toDomain).toList();
    }

    @Override
    @Transactional
    // Defensive consistency: findById + save is otherwise two separate auto-committing calls,
    // same shape as the race fixed in ConsentRepositoryAdapter#save. Currently safe only because
    // every caller of updateStatus holds the Postgres advisory lock that also guards rotateTo
    // (below, which IS @Transactional) — but that's an invariant of the caller, not of this
    // method, so it shouldn't be the only thing keeping this correct.
    public void updateStatus(String kid, SigningKeyStatus status, Instant activeUntil) {
        SigningKeyEntity entity = jpaRepository.findById(kid)
                .orElseThrow(() -> new IllegalArgumentException("Unknown kid: " + kid));
        entity.setStatus(status.name());
        entity.setActiveUntil(activeUntil);
        jpaRepository.save(entity);
    }

    @Override
    @Transactional
    public SigningKey rotateTo(SigningKey newActiveKey, Instant retiringUntil) {
        // Degrade BEFORE inserting: the partial unique index "exactly one ACTIVE" must not
        // be violated even transiently within the transaction.
        jpaRepository.findFirstByStatusOrderByActiveFromDesc(SigningKeyStatus.ACTIVE.name())
                .ifPresent(previous -> {
                    previous.setStatus(SigningKeyStatus.RETIRING.name());
                    previous.setActiveUntil(retiringUntil);
                    jpaRepository.save(previous);
                });
        jpaRepository.flush();
        return save(newActiveKey);
    }

    private static SigningKey toDomain(SigningKeyEntity entity) {
        return new SigningKey(entity.getKid(), SigningAlgorithm.valueOf(entity.getAlgorithm()), entity.getPublicKeyJwk(),
                entity.getPrivateKeyEncrypted(), SigningKeyStatus.valueOf(entity.getStatus()),
                entity.getActiveFrom(), entity.getActiveUntil(), entity.getCreatedAt());
    }
}
