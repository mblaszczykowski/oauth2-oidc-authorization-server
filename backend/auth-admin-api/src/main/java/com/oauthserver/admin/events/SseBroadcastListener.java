package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Observer, drugi (niezależny od audytu) słuchacz tego samego {@link AuthEvent} — pcha
 * zdarzenia na żywo do podłączonych klientów SSE (dashboard w konsoli).
 * <p>
 * {@code AFTER_COMMIT} + {@code @Async} są tu krytyczne, a nie kosmetyczne. Wcześniej
 * {@code @EventListener} wykonywał się synchronicznie, NA WĄTKU WYDAJĄCYM TOKEN i WEWNĄTRZ
 * jego transakcji, co dawało trzy osobne problemy:
 * <ol>
 *   <li>{@code emitter.send()} rzuca {@code IllegalStateException} (nie {@code IOException})
 *       gdy emitter jest już zamknięty — a łapaliśmy tylko {@code IOException}. Zamknięcie
 *       karty w przeglądarce w złym momencie wywracało legalną wymianę tokena na 500.</li>
 *   <li>{@code send()} blokuje: wolny konsument SSE zatrzymywał wydawanie tokena, trzymając
 *       przy tym blokadę {@code SELECT ... FOR UPDATE} na wierszu refresh tokena.</li>
 *   <li>Broadcast szedł PRZED commitem, więc dashboard mógł pokazać zdarzenie z transakcji,
 *       która ostatecznie się nie zacommitowała.</li>
 * </ol>
 * {@code fallbackExecution = true} zachowuje działanie dla zdarzeń publikowanych poza
 * transakcją (np. rotacja klucza ze schedulera).
 */
@Component
public class SseBroadcastListener {

    private static final Logger log = LoggerFactory.getLogger(SseBroadcastListener.class);

    /** Limit podłączonych klientów — /admin/** jest wystawione, a emitter bez timeoutu żyje
     *  do rozłączenia, więc bez ograniczenia to niekontrolowany wzrost pamięci. */
    private static final int MAX_EMITTERS = 50;

    private final CopyOnWriteArrayList<SseEmitter> emitters = new CopyOnWriteArrayList<>();

    /** @return {@code null} gdy osiągnięto limit połączeń. */
    public SseEmitter register() {
        if (emitters.size() >= MAX_EMITTERS) {
            return null;
        }
        SseEmitter emitter = new SseEmitter(0L); // bez timeoutu — trzymany do rozłączenia klienta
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
        for (SseEmitter emitter : emitters) {
            try {
                emitter.send(SseEmitter.event().name(event.type()).data(payload));
            } catch (Exception e) {
                // Exception, nie IOException — patrz javadoc klasy.
                emitters.remove(emitter);
                emitter.completeWithError(e);
            }
        }
    }

    /** Utrzymuje połączenia przy życiu i pozwala wykryć martwe bez czekania na realne zdarzenie. */
    void heartbeat() {
        for (SseEmitter emitter : emitters) {
            try {
                emitter.send(SseEmitter.event().comment("keep-alive"));
            } catch (Exception e) {
                emitters.remove(emitter);
                log.debug("Usunięto martwy emitter SSE", e);
            }
        }
    }

    int connectedCount() {
        return emitters.size();
    }
}
