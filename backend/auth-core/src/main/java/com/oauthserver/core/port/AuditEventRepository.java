package com.oauthserver.core.port;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.model.AuditEventEntry;

import java.util.List;

/** Trwały log zdarzeń bezpieczeństwa -> zasila tabelę w admin dashboardzie (plan.md §7E). */
public interface AuditEventRepository {
    void save(AuthEvent event);

    List<AuditEventEntry> findRecent(int limit);
}
