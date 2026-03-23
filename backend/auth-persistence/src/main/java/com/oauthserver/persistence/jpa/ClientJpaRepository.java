package com.oauthserver.persistence.jpa;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.transaction.annotation.Transactional;

interface ClientJpaRepository extends JpaRepository<ClientEntity, UUID> {
  Optional<ClientEntity> findByClientId(String clientId);

  @Transactional
  @Modifying
  int deleteByClientId(String clientId);
}
