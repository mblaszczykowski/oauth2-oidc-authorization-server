package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@Component
public class SseBroadcastListener {

  private static final Logger log = LoggerFactory.getLogger(SseBroadcastListener.class);

  private static final int MAX_EMITTERS = 50;

  private final CopyOnWriteArrayList<SseEmitter> emitters = new CopyOnWriteArrayList<>();

  public SseEmitter register() {
    if (emitters.size() >= MAX_EMITTERS) {
      return null;
    }
    SseEmitter emitter = new SseEmitter(0L);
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

  private void send(SseEmitter.SseEventBuilder message) {
    for (SseEmitter emitter : emitters) {
      try {
        emitter.send(message);
      } catch (Exception e) {

        emitters.remove(emitter);
        emitter.completeWithError(e);
      }
    }
  }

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
