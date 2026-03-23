package com.oauthserver.persistence.jpa;

import java.util.List;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

interface AuditEventJpaRepository extends JpaRepository<AuditEventEntity, Long> {
  List<AuditEventEntity> findAllByOrderByOccurredAtDesc(Pageable pageable);
}
