package com.oauthserver.persistence.jpa;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

interface SigningKeyJpaRepository extends JpaRepository<SigningKeyEntity, String> {
    Optional<SigningKeyEntity> findFirstByStatus(String status);

    List<SigningKeyEntity> findByStatusIn(List<String> statuses);
}
