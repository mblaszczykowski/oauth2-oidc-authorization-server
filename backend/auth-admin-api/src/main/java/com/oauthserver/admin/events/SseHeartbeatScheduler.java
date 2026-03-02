package com.oauthserver.admin.events;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Emittery SSE nie mają timeoutu, więc bez ruchu martwe połączenia byłyby wykrywane dopiero
 *  przy następnym realnym zdarzeniu — co przy cichym systemie oznacza "nigdy". */
@Component
class SseHeartbeatScheduler {

    private final SseBroadcastListener broadcaster;

    SseHeartbeatScheduler(SseBroadcastListener broadcaster) {
        this.broadcaster = broadcaster;
    }

    @Scheduled(fixedDelayString = "PT30S")
    void sendHeartbeat() {
        broadcaster.heartbeat();
    }
}
