package com.oauthserver.core.port;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.model.AuditEventEntry;
import java.util.List;

public interface AuditEventRepository {
  void save(AuthEvent event);

  List<AuditEventEntry> findRecent(int limit);
}
