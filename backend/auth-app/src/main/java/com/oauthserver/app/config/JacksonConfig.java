package com.oauthserver.app.config;

import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.module.SimpleModule;
import tools.jackson.databind.ser.std.StdSerializer;

/**
 * Protocol enums serialize as their wire value, not the Java constant name.
 * <p>
 * The console used to show {@code AUTHORIZATION_CODE} where an OAuth reader expects
 * {@code authorization_code} — and client registration already ACCEPTED the wire value
 * ({@code GrantType.fromWireValue}), so the API was asymmetric: it accepted one shape and
 * returned another.
 * <p>
 * This is configured here rather than as {@code @JsonValue} on the enum because
 * {@code auth-core} deliberately imports no framework at all (ADR-0001).
 */
@Configuration
public class JacksonConfig {

    @Bean
    public SimpleModule protocolEnumModule() {
        SimpleModule module = new SimpleModule("protocol-enums");
        module.addSerializer(GrantType.class, new StdSerializer<>(GrantType.class) {
            @Override
            public void serialize(GrantType value, tools.jackson.core.JsonGenerator gen,
                                   tools.jackson.databind.SerializationContext context) {
                gen.writeString(value.wireValue());
            }
        });
        module.addSerializer(TokenEndpointAuthMethod.class, new StdSerializer<>(TokenEndpointAuthMethod.class) {
            @Override
            public void serialize(TokenEndpointAuthMethod value, tools.jackson.core.JsonGenerator gen,
                                   tools.jackson.databind.SerializationContext context) {
                gen.writeString(value.wireValue());
            }
        });
        return module;
    }
}
