package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.port.AuditEventRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

@Component
public class AuditPersistenceListener {

  private static final Logger log = LoggerFactory.getLogger(AuditPersistenceListener.class);

  private final AuditEventRepository auditEventRepository;

  public AuditPersistenceListener(AuditEventRepository auditEventRepository) {
    this.auditEventRepository = auditEventRepository;
  }

  @EventListener
  public void onEvent(AuthEvent event) {
    try {
      auditEventRepository.save(event);
    } catch (RuntimeException e) {
      log.error(
          "Failed to persist audit event type={} at={} — the operation that published "
              + "it is deliberately unaffected",
          event.type(),
          event.at(),
          e);
    }
  }
}
