package com.oauthserver.admin.events;

import com.oauthserver.core.model.AuditEventEntry;
import com.oauthserver.core.port.AuditEventRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
public class AdminAuditController {

    private final AuditEventRepository auditEventRepository;

    public AdminAuditController(AuditEventRepository auditEventRepository) {
        this.auditEventRepository = auditEventRepository;
    }

    @GetMapping("/admin/audit")
    public List<AuditEventEntry> recent(@RequestParam(defaultValue = "50") int limit) {
        // clamp, not min: PageRequest.of(0, 0) throws IllegalArgumentException, so
        // ?limit=0 (or negative) would otherwise end in a 500.
        return auditEventRepository.findRecent(Math.clamp(limit, 1, 200));
    }
}
