package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.port.AuditEventRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/** The first of two independent {@link AuthEvent} listeners (Observer, ADR-0006) — durable
 *  write to audit_events, entirely unaware of {@link SseBroadcastListener}'s existence. */
@Component
public class AuditPersistenceListener {

    private static final Logger log = LoggerFactory.getLogger(AuditPersistenceListener.class);

    private final AuditEventRepository auditEventRepository;

    public AuditPersistenceListener(AuditEventRepository auditEventRepository) {
        this.auditEventRepository = auditEventRepository;
    }

    /**
     * The listeners are described as "independent", but that was only true of what they KNOW,
     * not of how they FAIL. Spring's default multicaster invokes plain listeners synchronously
     * with no try/catch, so an exception here propagated into whatever business operation
     * published the event — and skipped every listener registered after this one.
     * <p>
     * Concretely: {@code AuthorizationRequestService} saves the authenticated session BEFORE
     * publishing {@code LoginSucceeded}. A database hiccup in this durable ({@code REQUIRES_NEW})
     * write therefore surfaced as a non-OAuth 500 to a user who was, in the stored data, already
     * logged in. A failed audit write must be loud in the logs, never fatal to the request.
     */
    @EventListener
    public void onEvent(AuthEvent event) {
        try {
            auditEventRepository.save(event);
        } catch (RuntimeException e) {
            log.error("Failed to persist audit event type={} at={} — the operation that published "
                    + "it is deliberately unaffected", event.type(), event.at(), e);
        }
    }
}
