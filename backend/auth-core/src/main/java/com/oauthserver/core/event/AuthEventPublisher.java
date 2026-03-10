package com.oauthserver.core.event;

/** Port — the implementation in auth-app wraps Spring's {@code ApplicationEventPublisher},
 *  so auth-flows/auth-pipeline don't need to depend on Spring. */
public interface AuthEventPublisher {
    void publish(AuthEvent event);
}
