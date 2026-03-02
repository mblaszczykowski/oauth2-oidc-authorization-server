package com.oauthserver.app.config;

import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.pipeline.AuthorizePipelineFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class PipelineConfig {

    @Bean
    public AuthorizePipelineFactory authorizePipelineFactory(ClientRepository clientRepository) {
        return new AuthorizePipelineFactory(clientRepository);
    }
}
