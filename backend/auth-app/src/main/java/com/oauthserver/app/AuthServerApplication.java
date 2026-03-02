package com.oauthserver.app;

import com.oauthserver.app.config.OAuthProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Pakiet głównej klasy to {@code com.oauthserver.app}, ale kod rozsiany jest po
 * {@code com.oauthserver.*} (core/jwt/pipeline/flows/oidc/persistence/web/admin) —
 * domyślny component scan @SpringBootApplication sięga tylko w dół od własnego pakietu,
 * więc trzeba go jawnie rozszerzyć (tak samo z encjami/repozytoriami JPA).
 */
@SpringBootApplication
@ComponentScan(basePackages = "com.oauthserver")
@EntityScan(basePackages = "com.oauthserver.persistence.jpa")
@EnableJpaRepositories(basePackages = "com.oauthserver.persistence.jpa")
@EnableConfigurationProperties(OAuthProperties.class)
@EnableScheduling
public class AuthServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthServerApplication.class, args);
    }
}
