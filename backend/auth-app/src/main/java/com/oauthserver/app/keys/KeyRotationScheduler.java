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
 * Bootstrap + schedule for key rotation.
 * <p>
 * Implements {@link InitializingBean} instead of listening for {@code ApplicationReadyEvent}:
 * the ready event fires AFTER the servlet container has started, so on a fresh database there
 * was a real window where /token and /.well-known/jwks.json were reachable but no signing key
 * existed yet — i.e. a 500. Bean initialization transitively depends on
 * EntityManagerFactory, which Boot makes depend on Flyway, so the ordering migrations → key →
 * port opens is enforced without any @DependsOn.
 */
@Component
public class KeyRotationScheduler implements InitializingBean {

    private static final Logger log = LoggerFactory.getLogger(KeyRotationScheduler.class);

    /** An arbitrary constant — identifies THIS operation in the global advisory-lock namespace. */
    private static final long ROTATION_LOCK_ID = 0x0A117L;

    private final KeyRotationService keyRotationService;
    private final JdbcTemplate jdbcTemplate;

    public KeyRotationScheduler(KeyRotationService keyRotationService, JdbcTemplate jdbcTemplate) {
        this.keyRotationService = keyRotationService;
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void afterPropertiesSet() {
        withLeaderLock("key bootstrap", () -> keyRotationService.ensureActiveKeyExists(SigningAlgorithm.RS256));
    }

    /** Daily at 3:00 UTC — moves RETIRING -> RETIRED keys once the overlap window has passed. */
    @Scheduled(cron = "0 0 3 * * *", zone = "UTC")
    public void retireExpiredKeys() {
        withLeaderLock("key retirement", keyRotationService::retireExpiredKeys);
    }

    /** 1st of the month at 3:30 UTC — periodic signing key rotation. */
    @Scheduled(cron = "0 30 3 1 * *", zone = "UTC")
    public void rotateSigningKey() {
        withLeaderLock("key rotation", () -> keyRotationService.rotate(SigningAlgorithm.RS256));
    }

    /**
     * Postgres advisory lock instead of ShedLock — zero new dependencies, and it's enough: with
     * multiple instances, each one firing the same cron unguarded would create N new ACTIVE keys,
     * of which only one should end up correctly degraded.
     * <p>
     * A session-level lock (not {@code _xact_}) held explicitly on a single connection via
     * {@link ConnectionCallback}: {@code pg_try_advisory_xact_lock} would release immediately,
     * because without a surrounding transaction every JdbcTemplate query is its own autocommit,
     * and two separate calls have no guarantee of landing on the same pooled connection.
     */
    private void withLeaderLock(String operation, Runnable work) {
        jdbcTemplate.execute((ConnectionCallback<Void>) connection -> {
            if (!tryLock(connection)) {
                log.debug("Skipping {} — another instance holds the lock", operation);
                return null;
            }
            try {
                work.run();
            } catch (RuntimeException e) {
                // The cron survives the exception (Spring logs it and reschedules), but a silent
                // rotation failure is exactly the kind of outage that only gets noticed once
                // every key has expired.
                log.error("Signing key operation failed: {}", operation, e);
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
            // The lock disappears with the session anyway — no reason to fail an operation that succeeded.
            log.warn("Failed to release the key-rotation advisory lock", e);
        }
    }
}
