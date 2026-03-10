package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;

import java.util.LinkedHashMap;
import java.util.Map;

final class EventSerializer {

    private EventSerializer() {
    }

    static Map<String, Object> toPayload(AuthEvent event) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("type", event.type());
        payload.put("at", event.at().toString());

        switch (event) {
            case AuthEvent.TokenIssued e -> {
                payload.put("clientId", e.clientId());
                payload.put("userId", e.userId());
                payload.put("grantType", e.grantType());
            }
            case AuthEvent.TokenRevoked e -> {
                payload.put("clientId", e.clientId());
                payload.put("userId", e.userId());
                payload.put("tokenType", e.tokenType());
                payload.put("reason", e.reason());
            }
            case AuthEvent.ReuseDetected e -> {
                payload.put("clientId", e.clientId());
                payload.put("userId", e.userId());
                payload.put("familyId", e.familyId().toString());
            }
            case AuthEvent.LoginFailed e -> {
                payload.put("username", e.username());
            }
            case AuthEvent.LoginSucceeded e -> {
                payload.put("username", e.username());
                payload.put("userId", e.userId().toString());
            }
            case AuthEvent.ConsentGranted e -> {
                payload.put("clientId", e.clientId());
                payload.put("userId", e.userId().toString());
            }
            case AuthEvent.KeyRotated e -> {
                payload.put("newKid", e.newKid());
                payload.put("previousKid", e.previousKid());
            }
            case AuthEvent.KeyRetired e -> payload.put("kid", e.kid());
        }
        return payload;
    }
}
