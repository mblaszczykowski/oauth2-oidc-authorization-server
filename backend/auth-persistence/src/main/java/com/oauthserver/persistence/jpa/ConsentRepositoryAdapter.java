package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.Consent;
import com.oauthserver.core.port.ConsentRepository;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Component
public class ConsentRepositoryAdapter implements ConsentRepository {

    private final ConsentJpaRepository jpaRepository;

    public ConsentRepositoryAdapter(ConsentJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    /**
     * Upsert by natural key. The table has {@code UNIQUE (user_id, client_id)}, and the entity
     * has an externally-assigned {@code @Id} with no generator — so {@code save()} with a fresh
     * UUID always took the INSERT path and blew up on the constraint. Reachable in normal use:
     * consent expires after 90 days, or the client asks for a wider scope than previously
     * granted — the consent form is shown again, and approving it ended in a 500 (confirmed
     * empirically: duplicate key value violates unique constraint).
     * <p>
     * The same pattern as in {@link ClientRepositoryAdapter#save} — present there, missing here.
     */
    @Override
    public Consent save(Consent consent) {
        UUID id = jpaRepository.findByUserIdAndClientId(consent.userId(), consent.clientId())
                .map(ConsentEntity::getId)
                .orElse(consent.id());
        ConsentEntity entity = new ConsentEntity(id, consent.userId(), consent.clientId(),
                consent.scope().toArray(String[]::new), consent.grantedAt(), consent.expiresAt());
        return toDomain(jpaRepository.save(entity));
    }

    @Override
    public Optional<Consent> findByUserAndClient(UUID userId, String clientId) {
        return jpaRepository.findByUserIdAndClientId(userId, clientId).map(ConsentRepositoryAdapter::toDomain);
    }

    private static Consent toDomain(ConsentEntity entity) {
        return new Consent(entity.getId(), entity.getUserId(), entity.getClientId(),
                Set.copyOf(Arrays.asList(entity.getScope())), entity.getGrantedAt(), entity.getExpiresAt());
    }
}
