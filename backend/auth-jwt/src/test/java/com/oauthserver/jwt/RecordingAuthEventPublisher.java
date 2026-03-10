package com.oauthserver.jwt;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;

import java.util.ArrayList;
import java.util.List;

final class RecordingAuthEventPublisher implements AuthEventPublisher {

    final List<AuthEvent> published = new ArrayList<>();

    @Override
    public void publish(AuthEvent event) {
        published.add(event);
    }
}
