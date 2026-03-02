package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** Widok "do odczytu" audytu — celowo osobny od {@link com.oauthserver.core.event.AuthEvent}
 *  (to zdarzenie "do zapisu"/emisji); odczyt z listy w admin dashboardzie nie musi odtwarzać
 *  dokładnego podtypu sealed interface, wystarczy płaski rekord. */
public record AuditEventEntry(
        String eventType,
        String clientId,
        UUID userId,
        Map<String, Object> metadata,
        Instant occurredAt
) {
}
