package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** A "read-side" view of the audit log — deliberately separate from
 *  {@link com.oauthserver.core.event.AuthEvent} (that's the "write-side"/emission event);
 *  reading the list for the admin dashboard doesn't need to reconstruct the exact sealed
 *  interface subtype, a flat record is enough. */
public record AuditEventEntry(
        String eventType,
        String clientId,
        UUID userId,
        Map<String, Object> metadata,
        Instant occurredAt
) {
}
