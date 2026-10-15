package com.oauthserver.app.keys;

import com.oauthserver.core.model.SigningAlgorithm;
import com.oauthserver.jwt.KeyRotationService;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class KeyRotationScheduler implements InitializingBean {

  private static final Logger log = LoggerFactory.getLogger(KeyRotationScheduler.class);

  private static final long ROTATION_LOCK_ID = 0x0A117L;

  private final KeyRotationService keyRotationService;
  private final JdbcTemplate jdbcTemplate;

  public KeyRotationScheduler(KeyRotationService keyRotationService, JdbcTemplate jdbcTemplate) {
    this.keyRotationService = keyRotationService;
    this.jdbcTemplate = jdbcTemplate;
  }

  @Override
  public void afterPropertiesSet() {
    withLeaderLock(
        "key bootstrap",
        () -> keyRotationService.ensureActiveKeyExists(SigningAlgorithm.RS256),
        true);
  }

  @Scheduled(cron = "0 0 3 * * *", zone = "UTC")
  public void retireExpiredKeys() {
    withLeaderLock("key retirement", keyRotationService::retireExpiredKeys);
  }

  @Scheduled(cron = "0 30 3 1 * *", zone = "UTC")
  public void rotateSigningKey() {
    withLeaderLock("key rotation", () -> keyRotationService.rotate(SigningAlgorithm.RS256));
  }

  private void withLeaderLock(String operation, Runnable work) {
    withLeaderLock(operation, work, false);
  }

  private void withLeaderLock(String operation, Runnable work, boolean waitForLeader) {
    jdbcTemplate.execute(
        (ConnectionCallback<Void>)
            connection -> {
              if (!tryLock(connection, waitForLeader)) {
                log.debug("Skipping {} — another instance holds the lock", operation);
                return null;
              }
              try {
                work.run();
              } catch (RuntimeException e) {

                log.error("Signing key operation failed: {}", operation, e);
                throw e;
              } finally {
                unlock(connection);
              }
              return null;
            });
  }

  private static boolean tryLock(Connection connection, boolean waitForLeader) throws SQLException {
    try (PreparedStatement statement =
        connection.prepareStatement(
            waitForLeader ? "SELECT pg_advisory_lock(?)" : "SELECT pg_try_advisory_lock(?)")) {
      statement.setLong(1, ROTATION_LOCK_ID);
      try (ResultSet rs = statement.executeQuery()) {
        return rs.next() && (waitForLeader || rs.getBoolean(1));
      }
    }
  }

  private static void unlock(Connection connection) {
    try (PreparedStatement statement =
        connection.prepareStatement("SELECT pg_advisory_unlock(?)")) {
      statement.setLong(1, ROTATION_LOCK_ID);
      statement.execute();
    } catch (SQLException e) {

      log.warn("Failed to release the key-rotation advisory lock", e);
    }
  }
}
