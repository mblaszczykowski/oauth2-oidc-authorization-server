package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Observer pattern, drugi (niezależny od audytu) słuchacz tego samego {@link AuthEvent}
 * (plan.md §4, §7) — pcha zdarzenia na żywo do wszystkich podłączonych klientów SSE
 * (live sequence diagram / dashboard w konsoli).
 */
@Component
public class SseBroadcastListener {

    private final CopyOnWriteArrayList<SseEmitter> emitters = new CopyOnWriteArrayList<>();

    public SseEmitter register() {
        SseEmitter emitter = new SseEmitter(0L); // bez timeoutu — trzymany do rozłączenia klienta
        emitters.add(emitter);
        emitter.onCompletion(() -> emitters.remove(emitter));
        emitter.onTimeout(() -> emitters.remove(emitter));
        emitter.onError(ex -> emitters.remove(emitter));
        return emitter;
    }

    @EventListener
    public void onEvent(AuthEvent event) {
        Map<String, Object> payload = EventSerializer.toPayload(event);
        for (SseEmitter emitter : emitters) {
            try {
                emitter.send(SseEmitter.event().name(payload.get("type").toString()).data(payload));
            } catch (IOException e) {
                emitters.remove(emitter);
            }
        }
    }
}
