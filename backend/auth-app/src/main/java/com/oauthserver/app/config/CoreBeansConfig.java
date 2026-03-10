package com.oauthserver.app.config;

import com.oauthserver.core.event.AuthEventPublisher;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

@Configuration
public class CoreBeansConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }

    /** Adapts the auth-core port onto Spring's event mechanism — the only place where
     *  auth-flows/auth-jwt "touch" Spring indirectly, through an interface, not directly. */
    @Bean
    public AuthEventPublisher authEventPublisher(ApplicationEventPublisher springPublisher) {
        return springPublisher::publishEvent;
    }
}
