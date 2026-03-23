package com.oauthserver.core.model;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record AuditEventEntry(
    String eventType,
    String clientId,
    UUID userId,
    Map<String, Object> metadata,
    Instant occurredAt) {}
