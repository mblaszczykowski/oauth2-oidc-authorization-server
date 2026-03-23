package com.oauthserver.persistence.jpa;

import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

interface RefreshTokenJpaRepository extends JpaRepository<RefreshTokenEntity, UUID> {

  @Transactional(propagation = Propagation.MANDATORY)
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select t from RefreshTokenEntity t where t.tokenHash = :tokenHash")
  Optional<RefreshTokenEntity> findByTokenHashForUpdate(String tokenHash);

  Optional<RefreshTokenEntity> findByTokenHash(String tokenHash);

  @Transactional(propagation = Propagation.REQUIRES_NEW)
  @Modifying(clearAutomatically = true)
  @Query(
      "update RefreshTokenEntity t set t.revoked = true, t.revokedReason = :reason where t.familyId = :familyId and t.revoked = false")
  int revokeFamily(UUID familyId, String reason);

  @Transactional(propagation = Propagation.REQUIRES_NEW)
  @Modifying
  @Query(
      "update RefreshTokenEntity t set t.revoked = true, t.revokedReason = :reason where t.id = :id and t.revoked = false")
  int revokeIndependently(UUID id, String reason);
}
