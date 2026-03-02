package com.oauthserver.persistence.jpa;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

interface SigningKeyJpaRepository extends JpaRepository<SigningKeyEntity, String> {
    /** ORDER BY: przy przejściowo dwóch kluczach ACTIVE wybór musi być deterministyczny,
     *  a nie zależny od kolejności zwracanej przez Postgresa. */
    Optional<SigningKeyEntity> findFirstByStatusOrderByActiveFromDesc(String status);

    List<SigningKeyEntity> findByStatusIn(List<String> statuses);
}
