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

    @Override
    public Consent save(Consent consent) {
        ConsentEntity entity = new ConsentEntity(consent.id(), consent.userId(), consent.clientId(),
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
