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
     * Upsert po kluczu naturalnym. Tabela ma {@code UNIQUE (user_id, client_id)}, a encja ma
     * nadawane z zewnątrz {@code @Id} bez generatora — więc {@code save()} z nowym UUID zawsze
     * szedł ścieżką INSERT i wywracał się na constraincie. Reachable w normalnym użyciu: zgoda
     * wygasa po 90 dniach albo klient prosi o szerszy scope niż poprzednio zaakceptowany, wtedy
     * formularz zgody pokazuje się ponownie i jego zatwierdzenie kończyło się 500 (potwierdzone
     * empirycznie: duplicate key value violates unique constraint).
     * <p>
     * Ten sam wzorzec, co w {@link ClientRepositoryAdapter#save} — tam był, tutaj go brakowało.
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
