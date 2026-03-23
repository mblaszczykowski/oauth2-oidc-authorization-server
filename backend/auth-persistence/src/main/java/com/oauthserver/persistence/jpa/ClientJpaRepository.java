package com.oauthserver.persistence.jpa;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

interface ClientJpaRepository extends JpaRepository<ClientEntity, UUID> {
    Optional<ClientEntity> findByClientId(String clientId);

    /**
     * Explicit {@code @Transactional @Modifying} — a derived delete is NOT a
     * {@code SimpleJpaRepository} method, so it only inherits that class's
     * {@code @Transactional(readOnly = true)}. Spring then sets the Hibernate session to
     * {@code FlushMode.MANUAL}, and {@code em.remove()} throws
     * "No EntityManager with actual transaction available" without this annotation.
     */
    @Transactional
    @Modifying
    int deleteByClientId(String clientId);
}
