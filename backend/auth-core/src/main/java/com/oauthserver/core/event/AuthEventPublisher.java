package com.oauthserver.core.event;

public interface AuthEventPublisher {
  void publish(AuthEvent event);
}
