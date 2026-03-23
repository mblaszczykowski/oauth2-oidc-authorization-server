package com.oauthserver.persistence.jpa;

import com.oauthserver.core.model.Consent;
import com.oauthserver.core.port.ConsentRepository;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;

@Component
public class ConsentRepositoryAdapter implements ConsentRepository {

  private final ConsentJpaRepository jpaRepository;

  public ConsentRepositoryAdapter(ConsentJpaRepository jpaRepository) {
    this.jpaRepository = jpaRepository;
  }

  @Override
  public Consent save(Consent consent) {
    Optional<ConsentEntity> existing =
        jpaRepository.findByUserIdAndClientId(consent.userId(), consent.clientId());
    if (existing.isPresent()) {
      return toDomain(jpaRepository.save(entity(existing.get().getId(), consent)));
    }
    try {
      return toDomain(jpaRepository.save(entity(consent.id(), consent)));
    } catch (DataIntegrityViolationException raceLost) {
      UUID winnerId =
          jpaRepository
              .findByUserIdAndClientId(consent.userId(), consent.clientId())
              .map(ConsentEntity::getId)
              .orElseThrow(() -> raceLost);
      return toDomain(jpaRepository.save(entity(winnerId, consent)));
    }
  }

  private static ConsentEntity entity(UUID id, Consent consent) {
    return new ConsentEntity(
        id,
        consent.userId(),
        consent.clientId(),
        consent.scope().toArray(String[]::new),
        consent.grantedAt(),
        consent.expiresAt());
  }

  @Override
  public Optional<Consent> findByUserAndClient(UUID userId, String clientId) {
    return jpaRepository
        .findByUserIdAndClientId(userId, clientId)
        .map(ConsentRepositoryAdapter::toDomain);
  }

  private static Consent toDomain(ConsentEntity entity) {
    return new Consent(
        entity.getId(),
        entity.getUserId(),
        entity.getClientId(),
        Set.copyOf(Arrays.asList(entity.getScope())),
        entity.getGrantedAt(),
        entity.getExpiresAt());
  }
}
