package com.oauthserver.app.config;

import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.jwt.KeyRotationService;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Bootstrap + harmonogram rotacji kluczy (plan.md §6.6, §14 Faza 3). Konkretne crony zamiast
 *  liczenia interwału z Duration — czytelniejsze i wystarczające dla zakresu tego projektu;
 *  w produkcji: konfigurowalny interwał + alarm gdyby rotacja nie powiodła się N razy z rzędu. */
@Component
public class KeyRotationScheduler {

    private final KeyRotationService keyRotationService;

    public KeyRotationScheduler(KeyRotationService keyRotationService) {
        this.keyRotationService = keyRotationService;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void ensureActiveKeyOnStartup() {
        keyRotationService.ensureActiveKeyExists(SigningAlgorithm.RS256);
    }

    /** Codziennie o 3:00 — przenosi RETIRING -> RETIRED te klucze, których okno overlapu minęło. */
    @Scheduled(cron = "0 0 3 * * *")
    public void retireExpiredKeys() {
        keyRotationService.retireExpiredKeys();
    }

    /** 1. dnia miesiąca o 3:30 — okresowa rotacja klucza podpisującego. */
    @Scheduled(cron = "0 30 3 1 * *")
    public void rotateSigningKey() {
        keyRotationService.rotate(SigningAlgorithm.RS256);
    }
}
