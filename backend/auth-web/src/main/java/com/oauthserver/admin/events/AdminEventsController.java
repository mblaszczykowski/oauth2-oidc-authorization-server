package com.oauthserver.admin.events;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
public class AdminEventsController {

  private final SseBroadcastListener broadcaster;

  public AdminEventsController(SseBroadcastListener broadcaster) {
    this.broadcaster = broadcaster;
  }

  @GetMapping(value = "/admin/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
  public ResponseEntity<SseEmitter> events(
      @org.springframework.web.bind.annotation.RequestHeader("Authorization")
          String authorization) {
    SseEmitter emitter = broadcaster.register(authorization);
    return emitter == null
        ? ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build()
        : ResponseEntity.ok(emitter);
  }
}
