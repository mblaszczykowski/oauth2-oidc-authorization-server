package com.oauthserver.admin.events;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** SSE emitters have no timeout, so without traffic, dead connections would only be detected
 *  at the next real event — which on a quiet system means "never". */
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
