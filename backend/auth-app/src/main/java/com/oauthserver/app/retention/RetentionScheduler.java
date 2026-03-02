package com.oauthserver.app.retention;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;

/**
 * Codzienne sprzątanie wygasłych danych. Wcześniej NIC w systemie nie usuwało żadnego wiersza —
 * w repozytorium istniały dokładnie dwa zadania {@code @Scheduled} i oba dotyczyły rotacji
 * kluczy.
 * <p>
 * Advisory lock jak przy rotacji kluczy: przy wielu instancjach kasowanie ma się wykonać raz,
 * a nie N razy równolegle.
 */
@Component
public class RetentionScheduler {

    private static final Logger log = LoggerFactory.getLogger(RetentionScheduler.class);
    private static final long RETENTION_LOCK_ID = 0x0A118L;

    private final JdbcTemplate jdbcTemplate;

    public RetentionScheduler(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    // @Transactional jest tu WYMAGANE: pg_try_advisory_xact_lock zwalnia się z końcem
    // transakcji, a bez niej każde zapytanie JdbcTemplate to własny autocommit —
    // lock zniknąłby, zanim zaczęłoby się kasowanie.
    @Transactional
    @Scheduled(cron = "0 15 4 * * *", zone = "UTC")
    public void purgeExpiredData() {
        Boolean acquired = jdbcTemplate.queryForObject(
                "SELECT pg_try_advisory_xact_lock(?)", Boolean.class, RETENTION_LOCK_ID);
        if (!Boolean.TRUE.equals(acquired)) {
            log.debug("Pomijam sprzątanie — inna instancja trzyma lock");
            return;
        }
        Map<String, Object> deleted = jdbcTemplate.queryForMap(
                "SELECT * FROM purge_expired_authorization_data()");
        log.info("Sprzątanie retencyjne: {}", deleted);
    }
}
