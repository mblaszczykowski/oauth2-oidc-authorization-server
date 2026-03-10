package com.oauthserver.admin.events;

import com.oauthserver.core.port.AuditEventRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AdminAuditControllerTest {

    private AuditEventRepository auditEventRepository;
    private AdminAuditController controller;

    @BeforeEach
    void setUp() {
        auditEventRepository = mock(AuditEventRepository.class);
        controller = new AdminAuditController(auditEventRepository);
        when(auditEventRepository.findRecent(org.mockito.ArgumentMatchers.anyInt())).thenReturn(List.of());
    }

    @Test
    void zeroLimitIsClampedToOneInsteadOfThrowing() {
        controller.recent(0);

        verify(auditEventRepository).findRecent(eq(1));
    }

    @Test
    void negativeLimitIsClampedToOneInsteadOfThrowing() {
        controller.recent(-5);

        verify(auditEventRepository).findRecent(eq(1));
    }

    @Test
    void limitAboveTwoHundredIsClampedToTwoHundred() {
        controller.recent(10_000);

        verify(auditEventRepository).findRecent(eq(200));
    }

    @Test
    void limitWithinBoundsIsPassedThroughUnchanged() {
        controller.recent(50);

        verify(auditEventRepository).findRecent(eq(50));
    }
}
