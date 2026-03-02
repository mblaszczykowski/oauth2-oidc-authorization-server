package com.oauthserver.app.config;

import com.oauthserver.core.model.GrantType;
import com.oauthserver.core.model.TokenEndpointAuthMethod;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.module.SimpleModule;
import tools.jackson.databind.ser.std.StdSerializer;

/**
 * Enumy protokołu serializują się swoją wartością „na drucie”, nie nazwą stałej Javy.
 * <p>
 * Konsola pokazywała {@code AUTHORIZATION_CODE} tam, gdzie czytelnik OAuth spodziewa się
 * {@code authorization_code} — a rejestracja klienta PRZYJMOWAŁA już wartość z drutu
 * ({@code GrantType.fromWireValue}), więc API było niesymetryczne: co innego przyjmowało,
 * a co innego zwracało.
 * <p>
 * Konfiguracja stoi tutaj, a nie jako {@code @JsonValue} na enumie, bo {@code auth-core}
 * z założenia nie importuje żadnego frameworka (ADR-0001).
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
