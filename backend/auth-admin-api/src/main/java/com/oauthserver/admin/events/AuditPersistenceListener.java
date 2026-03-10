package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.port.AuditEventRepository;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/** The first of two independent {@link AuthEvent} listeners (Observer, ADR-0006) — durable
 *  write to audit_events, entirely unaware of {@link SseBroadcastListener}'s existence. */
@Component
public class AuditPersistenceListener {

    private final AuditEventRepository auditEventRepository;

    public AuditPersistenceListener(AuditEventRepository auditEventRepository) {
        this.auditEventRepository = auditEventRepository;
    }

    @EventListener
    public void onEvent(AuthEvent event) {
        auditEventRepository.save(event);
    }
}
