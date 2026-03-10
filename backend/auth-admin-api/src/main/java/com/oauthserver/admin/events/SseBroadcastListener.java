package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.RemoteAuthEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Async;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Observer, the second (audit-independent) listener of the same {@link AuthEvent} — pushes
 * events live to connected SSE clients (the console dashboard).
 * <p>
 * {@code AFTER_COMMIT} + {@code @Async} are critical here, not cosmetic. Previously
 * {@code @EventListener} ran synchronously, ON THE TOKEN-ISSUING THREAD and INSIDE its
 * transaction, which caused three separate problems:
 * <ol>
 *   <li>{@code emitter.send()} throws {@code IllegalStateException} (not {@code IOException})
 *       when the emitter is already closed — and we only caught {@code IOException}. Closing
 *       a browser tab at the wrong moment turned a legitimate token exchange into a 500.</li>
 *   <li>{@code send()} blocks: a slow SSE consumer stalled token issuance while holding the
 *       {@code SELECT ... FOR UPDATE} lock on the refresh token row.</li>
 *   <li>The broadcast ran BEFORE the commit, so the dashboard could show an event from a
 *       transaction that ultimately never committed.</li>
 * </ol>
 * {@code fallbackExecution = true} preserves behavior for events published outside a
 * transaction (e.g. key rotation from the scheduler).
 */
@Component
public class SseBroadcastListener {

    private static final Logger log = LoggerFactory.getLogger(SseBroadcastListener.class);

    /** Limit on connected clients — /admin/** is exposed, and an emitter with no timeout lives
     *  until disconnected, so without a cap this is unbounded memory growth. */
    private static final int MAX_EMITTERS = 50;

    private final CopyOnWriteArrayList<SseEmitter> emitters = new CopyOnWriteArrayList<>();

    /** @return {@code null} when the connection limit has been reached. */
    public SseEmitter register() {
        if (emitters.size() >= MAX_EMITTERS) {
            return null;
        }
        SseEmitter emitter = new SseEmitter(0L); // no timeout — held until the client disconnects
        emitters.add(emitter);
        emitter.onCompletion(() -> emitters.remove(emitter));
        emitter.onTimeout(() -> emitters.remove(emitter));
        emitter.onError(ex -> emitters.remove(emitter));
        return emitter;
    }

    @Async("sseExecutor")
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    public void onEvent(AuthEvent event) {
        Map<String, Object> payload = EventSerializer.toPayload(event);
        send(SseEmitter.event().name(event.type()).data(payload));
    }

    /**
     * The same event, produced on a DIFFERENT instance and relayed over the cluster bus. Without
     * this the dashboard only ever showed the subset of activity that happened to be routed to
     * whichever instance the operator's browser connected to.
     * <p>
     * The payload arrives already serialized, so it is forwarded verbatim with an explicit JSON
     * content type — re-parsing it into a Map only to have Jackson write the identical bytes back
     * out would be pure ceremony.
     */
    @Async("sseExecutor")
    @EventListener
    public void onRemoteEvent(RemoteAuthEvent event) {
        send(SseEmitter.event().name(event.type()).data(event.payloadJson(), MediaType.APPLICATION_JSON));
    }

    private void send(SseEmitter.SseEventBuilder message) {
        for (SseEmitter emitter : emitters) {
            try {
                emitter.send(message);
            } catch (Exception e) {
                // Exception, not IOException — see class javadoc.
                emitters.remove(emitter);
                emitter.completeWithError(e);
            }
        }
    }

    /** Keeps connections alive and lets dead ones be detected without waiting for a real event. */
    void heartbeat() {
        for (SseEmitter emitter : emitters) {
            try {
                emitter.send(SseEmitter.event().comment("keep-alive"));
            } catch (Exception e) {
                emitters.remove(emitter);
                log.debug("Removed dead SSE emitter", e);
            }
        }
    }
}
