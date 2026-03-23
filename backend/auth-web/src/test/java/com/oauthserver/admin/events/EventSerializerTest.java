package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class EventSerializerTest {

    private static final Instant AT = Instant.parse("2026-08-23T12:00:00Z");

    @Test
    void tokenIssuedSerializesClientUserAndGrantTypeButNotJti() {
        AuthEvent event = new AuthEvent.TokenIssued("demo-client", "user-1", "jti-should-not-leak",
                "authorization_code", AT);

        Map<String, Object> payload = EventSerializer.toPayload(event);

        assertThat(payload)
                .containsEntry("type", "TOKEN_ISSUED")
                .containsEntry("at", AT.toString())
                .containsEntry("clientId", "demo-client")
                .containsEntry("userId", "user-1")
                .containsEntry("grantType", "authorization_code")
                .doesNotContainKey("jti");
    }

    @Test
    void reuseDetectedSerializesFamilyIdAsString() {
        UUID familyId = UUID.fromString("11111111-2222-3333-4444-555555555555");
        AuthEvent event = new AuthEvent.ReuseDetected("demo-client", "user-1", familyId, AT);

        Map<String, Object> payload = EventSerializer.toPayload(event);

        assertThat(payload)
                .containsEntry("type", "REUSE_DETECTED")
                .containsEntry("clientId", "demo-client")
                .containsEntry("userId", "user-1")
                .containsEntry("familyId", "11111111-2222-3333-4444-555555555555");
    }

    @Test
    void keyRotatedSerializesKidsAndOmitsClientAndUserFields() {
        AuthEvent event = new AuthEvent.KeyRotated("2026-08-a1b2", "2026-07-c3d4", AT);

        Map<String, Object> payload = EventSerializer.toPayload(event);

        assertThat(payload)
                .containsEntry("type", "KEY_ROTATED")
                .containsEntry("newKid", "2026-08-a1b2")
                .containsEntry("previousKid", "2026-07-c3d4")
                .doesNotContainKeys("clientId", "userId");
    }
}
