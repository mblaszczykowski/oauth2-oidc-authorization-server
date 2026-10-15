package com.oauthserver.app.config;

import com.oauthserver.core.event.AuthEventPublisher;
import java.time.Clock;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class CoreBeansConfig {

  @Bean("oauthIssuer")
  public String oauthIssuer(OAuthProperties properties) {
    return properties.issuer();
  }

  @Bean
  public Clock clock() {
    return Clock.systemUTC();
  }

  @Bean
  public AuthEventPublisher authEventPublisher(ApplicationEventPublisher springPublisher) {
    return springPublisher::publishEvent;
  }
}
