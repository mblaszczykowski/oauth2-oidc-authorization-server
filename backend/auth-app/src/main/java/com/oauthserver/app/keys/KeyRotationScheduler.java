package com.oauthserver.app.keys;

import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.jwt.KeyRotationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * Bootstrap + harmonogram rotacji kluczy.
 * <p>
 * Implementuje {@link InitializingBean}, a nie nasłuchuje {@code ApplicationReadyEvent}:
 * ready-event leci PO wystartowaniu kontenera serwletów, więc na świeżej bazie istniało
 * realne okno, w którym /token i /.well-known/jwks.json były osiągalne, ale nie istniał
 * żaden klucz podpisujący — czyli 500. Inicjalizacja beana zależy tranzytywnie od
 * EntityManagerFactory, który Boot uzależnia od Flyway, więc kolejność migracje → klucz →
 * otwarcie portu jest wymuszona bez żadnego @DependsOn.
 */
@Component
public class KeyRotationScheduler implements InitializingBean {

    private static final Logger log = LoggerFactory.getLogger(KeyRotationScheduler.class);

    /** Dowolna stała — identyfikuje TĘ operację w globalnej przestrzeni advisory locków. */
    private static final long ROTATION_LOCK_ID = 0x0A117L;

    private final KeyRotationService keyRotationService;
    private final JdbcTemplate jdbcTemplate;

    public KeyRotationScheduler(KeyRotationService keyRotationService, JdbcTemplate jdbcTemplate) {
        this.keyRotationService = keyRotationService;
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void afterPropertiesSet() {
        withLeaderLock("bootstrap klucza", () -> keyRotationService.ensureActiveKeyExists(SigningAlgorithm.RS256));
    }

    /** Codziennie o 3:00 UTC — przenosi RETIRING -> RETIRED klucze po minięciu okna overlapu. */
    @Scheduled(cron = "0 0 3 * * *", zone = "UTC")
    public void retireExpiredKeys() {
        withLeaderLock("wygaszanie kluczy", keyRotationService::retireExpiredKeys);
    }

    /** 1. dnia miesiąca o 3:30 UTC — okresowa rotacja klucza podpisującego. */
    @Scheduled(cron = "0 30 3 1 * *", zone = "UTC")
    public void rotateSigningKey() {
        withLeaderLock("rotacja klucza", () -> keyRotationService.rotate(SigningAlgorithm.RS256));
    }

    /**
     * Advisory lock Postgresa zamiast ShedLocka — zero nowych zależności, a wystarcza: przy
     * wielu instancjach każda odpalała ten sam cron, więc powstawało N nowych kluczy ACTIVE,
     * z których degradowany był jeden.
     * <p>
     * Lock sesyjny (nie {@code _xact_}) trzymany jawnie na JEDNYM połączeniu przez
     * {@link ConnectionCallback}: {@code pg_try_advisory_xact_lock} zwolniłby się natychmiast,
     * bo bez otaczającej transakcji każde zapytanie JdbcTemplate to własny autocommit, a dwa
     * osobne wywołania nie mają gwarancji trafienia na to samo połączenie z puli.
     */
    private void withLeaderLock(String operation, Runnable work) {
        jdbcTemplate.execute((ConnectionCallback<Void>) connection -> {
            if (!tryLock(connection)) {
                log.debug("Pomijam {} — inna instancja trzyma lock", operation);
                return null;
            }
            try {
                work.run();
            } catch (RuntimeException e) {
                // Cron przeżyje wyjątek (Spring loguje i planuje ponownie), ale cicha porażka
                // rotacji to dokładnie ten rodzaj awarii, który zauważa się dopiero wtedy, gdy
                // wygasną wszystkie klucze.
                log.error("Operacja na kluczach podpisujących nie powiodła się: {}", operation, e);
                throw e;
            } finally {
                unlock(connection);
            }
            return null;
        });
    }

    private static boolean tryLock(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("SELECT pg_try_advisory_lock(?)")) {
            statement.setLong(1, ROTATION_LOCK_ID);
            try (ResultSet rs = statement.executeQuery()) {
                return rs.next() && rs.getBoolean(1);
            }
        }
    }

    private static void unlock(Connection connection) {
        try (PreparedStatement statement = connection.prepareStatement("SELECT pg_advisory_unlock(?)")) {
            statement.setLong(1, ROTATION_LOCK_ID);
            statement.execute();
        } catch (SQLException e) {
            // Lock i tak zniknie wraz z sesją — nie ma powodu wywracać operacji, która się udała.
            log.warn("Nie udało się zwolnić advisory locka rotacji kluczy", e);
        }
    }
}
