package com.oauthserver.persistence.jpa;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

interface SigningKeyJpaRepository extends JpaRepository<SigningKeyEntity, String> {

  Optional<SigningKeyEntity> findFirstByStatusOrderByActiveFromDesc(String status);

  List<SigningKeyEntity> findByStatusIn(List<String> statuses);
}
