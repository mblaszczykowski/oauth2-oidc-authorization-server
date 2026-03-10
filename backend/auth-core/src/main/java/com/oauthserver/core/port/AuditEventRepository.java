package com.oauthserver.core.port;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.model.AuditEventEntry;

import java.util.List;

/** Durable security event log -> feeds the audit table in the admin console. */
public interface AuditEventRepository {
    void save(AuthEvent event);

    List<AuditEventEntry> findRecent(int limit);
}
