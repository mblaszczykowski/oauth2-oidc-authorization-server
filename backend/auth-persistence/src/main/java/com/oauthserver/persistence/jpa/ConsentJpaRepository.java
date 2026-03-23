package com.oauthserver.persistence.jpa;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface ConsentJpaRepository extends JpaRepository<ConsentEntity, UUID> {
  Optional<ConsentEntity> findByUserIdAndClientId(UUID userId, String clientId);
}
