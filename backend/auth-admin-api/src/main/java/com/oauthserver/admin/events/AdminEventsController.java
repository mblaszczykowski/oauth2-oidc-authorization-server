package com.oauthserver.admin.events;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
public class AdminEventsController {

    private final SseBroadcastListener broadcaster;

    public AdminEventsController(SseBroadcastListener broadcaster) {
        this.broadcaster = broadcaster;
    }

    /** Konsumowane przez {@code EventSource} w przeglądarce (apps/console) do live sequence diagramu. */
    @GetMapping("/admin/events")
    public SseEmitter events() {
        return broadcaster.register();
    }
}
