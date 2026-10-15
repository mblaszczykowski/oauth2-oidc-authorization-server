package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.web.security.AdminAccessFilter;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.CopyOnWriteArrayList;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@Component
public class SseBroadcastListener {
  private static final int MAX_EMITTERS = 50;
  private static final Duration MAX_CONNECTION = Duration.ofMinutes(1);

  private record Connection(SseEmitter emitter, String authorization, Instant expiresAt) {}

  private final CopyOnWriteArrayList<Connection> connections = new CopyOnWriteArrayList<>();
  private final AdminAccessFilter adminAccess;
  private final Clock clock;

  public SseBroadcastListener(AdminAccessFilter adminAccess, Clock clock) {
    this.adminAccess = adminAccess;
    this.clock = clock;
  }

  public synchronized SseEmitter register(String authorization) {
    var identity = adminAccess.authenticate(authorization);
    Instant expiry = identity.claims().getExpirationTime().toInstant();
    if (!expiry.isAfter(clock.instant()) || connections.size() >= MAX_EMITTERS) return null;
    long timeout =
        Math.max(
            1,
            Math.min(
                MAX_CONNECTION.toMillis(), Duration.between(clock.instant(), expiry).toMillis()));
    SseEmitter emitter = new SseEmitter(timeout);
    Connection connection = new Connection(emitter, authorization, expiry);
    connections.add(connection);
    emitter.onCompletion(() -> connections.remove(connection));
    emitter.onTimeout(
        () -> {
          connections.remove(connection);
          emitter.complete();
        });
    emitter.onError(ex -> connections.remove(connection));
    return emitter;
  }

  private boolean authorized(Connection connection) {
    try {
      if (!connection.expiresAt().isAfter(clock.instant())) return false;
      adminAccess.authenticate(connection.authorization());
      return true;
    } catch (RuntimeException ignored) {
      return false;
    }
  }

  private void close(Connection connection) {
    connections.remove(connection);
    connection.emitter().complete();
  }

  @Async("sseExecutor")
  @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
  public void onEvent(AuthEvent event) {
    for (Connection connection : connections) {
      if (!authorized(connection)) {
        close(connection);
        continue;
      }
      try {
        connection
            .emitter()
            .send(SseEmitter.event().name(event.type()).data(EventSerializer.toPayload(event)));
      } catch (Exception e) {
        connections.remove(connection);
        connection.emitter().completeWithError(e);
      }
    }
  }

  void heartbeat() {
    for (Connection connection : connections) {
      if (!authorized(connection)) {
        close(connection);
        continue;
      }
      try {
        connection.emitter().send(SseEmitter.event().comment("keep-alive"));
      } catch (Exception e) {
        connections.remove(connection);
        connection.emitter().completeWithError(e);
      }
    }
  }
}
