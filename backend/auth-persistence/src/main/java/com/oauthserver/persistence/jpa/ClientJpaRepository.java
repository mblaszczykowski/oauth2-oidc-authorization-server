package com.oauthserver.persistence.jpa;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

interface ClientJpaRepository extends JpaRepository<ClientEntity, UUID> {
    Optional<ClientEntity> findByClientId(String clientId);

    /**
     * Jawne {@code @Transactional @Modifying} — derived delete NIE jest metodą
     * {@code SimpleJpaRepository}, więc dziedziczy jedynie jego klasowe
     * {@code @Transactional(readOnly = true)}. Spring ustawia wtedy sesji Hibernate
     * {@code FlushMode.MANUAL}, a {@code em.remove()} rzuca
     * "No EntityManager with actual transaction available" — endpoint DELETE /admin/clients
     * był przez to w 100% niedziałający (znalezione przy audycie, patrz ADR-0005).
     */
    @Transactional
    @Modifying
    int deleteByClientId(String clientId);
}
