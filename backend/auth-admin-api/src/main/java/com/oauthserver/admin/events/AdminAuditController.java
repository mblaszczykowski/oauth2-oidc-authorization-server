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
        return auditEventRepository.findRecent(Math.min(limit, 200));
    }
}
