package com.oauthserver.admin.events;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.nimbusds.jwt.JWTClaimsSet;
import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.exception.*;
import com.oauthserver.web.security.AdminAccessFilter;
import java.time.*;
import java.util.Date;
import org.junit.jupiter.api.Test;

class SseBroadcastListenerTest {
  @Test
  void capsConnectionsAndRechecksAuthorizationBeforeDeliveringEvents() {
    Instant now = Instant.parse("2026-10-15T10:00:00Z");
    var access = mock(AdminAccessFilter.class);
    var identity =
        new AdminAccessFilter.AdminIdentity(
            new JWTClaimsSet.Builder().expirationTime(Date.from(now.plusSeconds(120))).build(),
            null);
    when(access.authenticate("Bearer token")).thenReturn(identity);
    var listener = new SseBroadcastListener(access, Clock.fixed(now, ZoneOffset.UTC));
    for (int i = 0; i < 50; i++)
      assertThat(listener.register("Bearer token").getTimeout()).isEqualTo(60000L);
    assertThat(listener.register("Bearer token")).isNull();
    when(access.authenticate("Bearer token"))
        .thenThrow(new OAuthException(OAuthErrorCode.INVALID_TOKEN, "revoked"));
    listener.onEvent(new AuthEvent.LoginFailed("user", now));
    doReturn(identity).when(access).authenticate("Bearer token");
    assertThat(listener.register("Bearer token")).isNotNull();
  }

  @Test
  void refusesExpiredStreamAndSanitizesLogLines() {
    Instant now = Instant.parse("2026-10-15T10:00:00Z");
    var access = mock(AdminAccessFilter.class);
    when(access.authenticate("Bearer expired"))
        .thenReturn(
            new AdminAccessFilter.AdminIdentity(
                new JWTClaimsSet.Builder().expirationTime(Date.from(now.minusSeconds(1))).build(),
                null));
    assertThat(
            new SseBroadcastListener(access, Clock.fixed(now, ZoneOffset.UTC))
                .register("Bearer expired"))
        .isNull();
    assertThat(SecurityEventLogger.safe("name\r\nforged\u2028line")).isEqualTo("name__forged_line");
  }
}
