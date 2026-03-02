package com.oauthserver.app.config;

import com.oauthserver.jwt.SigningKeyResolver;
import com.oauthserver.oidc.DiscoveryDocumentService;
import com.oauthserver.oidc.IdTokenService;
import com.oauthserver.oidc.UserInfoService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

@Configuration
public class OidcConfig {

    @Bean
    public IdTokenService idTokenService(SigningKeyResolver signingKeyResolver, OAuthProperties properties, Clock clock) {
        return new IdTokenService(signingKeyResolver, properties.issuer(), properties.idTokenTtl(), clock);
    }

    @Bean
    public UserInfoService userInfoService() {
        return new UserInfoService();
    }

    @Bean
    public DiscoveryDocumentService discoveryDocumentService(OAuthProperties properties) {
        return new DiscoveryDocumentService(properties.issuer());
    }
}
