package com.oauthserver.app.config;

import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.module.SimpleModule;
import tools.jackson.databind.ser.std.StdSerializer;

@Configuration
public class JacksonConfig {

  @Bean
  public SimpleModule protocolEnumModule() {
    SimpleModule module = new SimpleModule("protocol-enums");
    module.addSerializer(
        GrantType.class,
        new StdSerializer<>(GrantType.class) {
          @Override
          public void serialize(
              GrantType value,
              tools.jackson.core.JsonGenerator gen,
              tools.jackson.databind.SerializationContext context) {
            gen.writeString(value.wireValue());
          }
        });
    module.addSerializer(
        TokenEndpointAuthMethod.class,
        new StdSerializer<>(TokenEndpointAuthMethod.class) {
          @Override
          public void serialize(
              TokenEndpointAuthMethod value,
              tools.jackson.core.JsonGenerator gen,
              tools.jackson.databind.SerializationContext context) {
            gen.writeString(value.wireValue());
          }
        });
    return module;
  }
}
