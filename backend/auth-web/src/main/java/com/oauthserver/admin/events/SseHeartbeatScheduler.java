package com.oauthserver.admin.events;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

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
