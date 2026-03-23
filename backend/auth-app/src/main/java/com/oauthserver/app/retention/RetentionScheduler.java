package com.oauthserver.app.retention;

import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
public class RetentionScheduler {

  private static final Logger log = LoggerFactory.getLogger(RetentionScheduler.class);
  private static final long RETENTION_LOCK_ID = 0x0A118L;

  private final JdbcTemplate jdbcTemplate;

  public RetentionScheduler(JdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  @Transactional
  @Scheduled(cron = "0 15 4 * * *", zone = "UTC")
  public void purgeExpiredData() {
    Boolean acquired =
        jdbcTemplate.queryForObject(
            "SELECT pg_try_advisory_xact_lock(?)", Boolean.class, RETENTION_LOCK_ID);
    if (!Boolean.TRUE.equals(acquired)) {
      log.debug("Skipping purge — another instance holds the lock");
      return;
    }
    Map<String, Object> deleted =
        jdbcTemplate.queryForMap("SELECT * FROM purge_expired_authorization_data()");
    log.info("Retention purge: {}", deleted);
  }
}
