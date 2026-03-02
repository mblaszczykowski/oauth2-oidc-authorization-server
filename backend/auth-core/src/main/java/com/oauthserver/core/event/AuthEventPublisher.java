package com.oauthserver.core.event;

/** Port — implementacja w auth-app opakowuje Spring {@code ApplicationEventPublisher},
 *  żeby auth-flows/auth-pipeline nie musiały zależeć od Springa. */
public interface AuthEventPublisher {
    void publish(AuthEvent event);
}
