package com.oauthserver.persistence.jpa;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

interface ConsentJpaRepository extends JpaRepository<ConsentEntity, UUID> {
    Optional<ConsentEntity> findByUserIdAndClientId(UUID userId, String clientId);
}
