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

    /** Adapter portu z auth-core na mechanizm eventów Springa — jedyne miejsce, gdzie
     *  auth-flows/auth-jwt "dotykają" Springa pośrednio, przez interfejs, nie wprost. */
    @Bean
    public AuthEventPublisher authEventPublisher(ApplicationEventPublisher springPublisher) {
        return springPublisher::publishEvent;
    }
}
