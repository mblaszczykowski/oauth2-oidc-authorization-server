package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.port.AuditEventRepository;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/** Pierwszy z dwóch niezależnych słuchaczy {@link AuthEvent} (Observer, plan.md §4) —
 *  trwały zapis do audit_events, całkowicie nieświadomy istnienia {@link SseBroadcastListener}. */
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
