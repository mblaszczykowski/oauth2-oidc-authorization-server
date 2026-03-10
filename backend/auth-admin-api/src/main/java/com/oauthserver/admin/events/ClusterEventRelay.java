package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.ClusterEventBus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import tools.jackson.databind.ObjectMapper;

/**
 * Pushes every locally-produced {@link AuthEvent} onto the {@link ClusterEventBus} so the other
 * instances can update the state only they hold: their signing-key cache and their SSE
 * connections.
 * <p>
 * Deliberately a separate listener rather than a branch inside {@link SseBroadcastListener} or
 * {@link com.oauthserver.admin.events.AuditPersistenceListener}: "tell the other nodes" is a
 * different concern from "tell the browsers attached to THIS node", and only the events that
 * originate here may be relayed. A remote event is never re-broadcast — that is what would turn
 * a two-node cluster into an infinite loop.
 * <p>
 * {@code AFTER_COMMIT} for the same reason as the SSE listener: no other instance should invalidate
 * a cache, or show an operator a row, for a transaction that ultimately rolled back.
 */
@Component
class ClusterEventRelay {

    private static final Logger log = LoggerFactory.getLogger(ClusterEventRelay.class);

    private final ClusterEventBus clusterEventBus;
    private final ObjectMapper objectMapper;

    ClusterEventRelay(ClusterEventBus clusterEventBus, ObjectMapper objectMapper) {
        this.clusterEventBus = clusterEventBus;
        this.objectMapper = objectMapper;
    }

    @Async("sseExecutor")
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    void relay(AuthEvent event) {
        try {
            clusterEventBus.broadcast(event.type(), objectMapper.writeValueAsString(EventSerializer.toPayload(event)));
        } catch (RuntimeException e) {
            // Isolated like every other listener: the cluster is an optimisation over each
            // instance's own cache TTL, never a correctness dependency of the request that
            // published the event.
            log.warn("Failed to relay event type={} to the cluster", event.type(), e);
        }
    }
}
