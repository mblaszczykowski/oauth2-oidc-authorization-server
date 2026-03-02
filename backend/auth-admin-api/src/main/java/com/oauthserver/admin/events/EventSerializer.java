package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;

import java.util.LinkedHashMap;
import java.util.Map;

final class EventSerializer {

    private EventSerializer() {
    }

    static Map<String, Object> toPayload(AuthEvent event) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("at", event.at().toString());

        switch (event) {
            case AuthEvent.TokenIssued e -> {
                payload.put("type", "TOKEN_ISSUED");
                payload.put("clientId", e.clientId());
                payload.put("userId", e.userId());
                payload.put("grantType", e.grantType());
            }
            case AuthEvent.TokenRevoked e -> {
                payload.put("type", "TOKEN_REVOKED");
                payload.put("clientId", e.clientId());
                payload.put("userId", e.userId());
                payload.put("tokenType", e.tokenType());
                payload.put("reason", e.reason());
            }
            case AuthEvent.ReuseDetected e -> {
                payload.put("type", "REUSE_DETECTED");
                payload.put("clientId", e.clientId());
                payload.put("userId", e.userId());
                payload.put("familyId", e.familyId().toString());
            }
            case AuthEvent.LoginFailed e -> {
                payload.put("type", "LOGIN_FAILED");
                payload.put("username", e.username());
            }
            case AuthEvent.LoginSucceeded e -> {
                payload.put("type", "LOGIN_SUCCEEDED");
                payload.put("username", e.username());
            }
            case AuthEvent.ConsentGranted e -> {
                payload.put("type", "CONSENT_GRANTED");
                payload.put("clientId", e.clientId());
            }
            case AuthEvent.KeyRotated e -> {
                payload.put("type", "KEY_ROTATED");
                payload.put("newKid", e.newKid());
                payload.put("previousKid", e.previousKid());
            }
        }
        return payload;
    }
}
