package com.oauthserver.app;

import com.oauthserver.app.config.OAuthProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * The main class lives in the {@code com.oauthserver.app} package, but the code is spread
 * across {@code com.oauthserver.*} (core/jwt/pipeline/flows/oidc/persistence/web/admin) —
 * {@code @SpringBootApplication}'s default component scan only reaches downward from its own
 * package, so it has to be widened explicitly via {@code scanBasePackages} (same story for the
 * JPA entities/repositories below).
 */
@SpringBootApplication(scanBasePackages = "com.oauthserver")
@EntityScan(basePackages = "com.oauthserver.persistence.jpa")
@EnableJpaRepositories(basePackages = "com.oauthserver.persistence.jpa")
@EnableConfigurationProperties(OAuthProperties.class)
@EnableScheduling
public class AuthServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthServerApplication.class, args);
    }
}
