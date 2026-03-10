package com.oauthserver.persistence.jpa;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

interface SigningKeyJpaRepository extends JpaRepository<SigningKeyEntity, String> {
    /** ORDER BY: if there are transiently two ACTIVE keys, the choice must be deterministic,
     *  not dependent on the order Postgres happens to return rows in. */
    Optional<SigningKeyEntity> findFirstByStatusOrderByActiveFromDesc(String status);

    List<SigningKeyEntity> findByStatusIn(List<String> statuses);
}
