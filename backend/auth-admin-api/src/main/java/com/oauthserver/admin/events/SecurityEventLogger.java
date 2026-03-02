package com.oauthserver.admin.events;

import com.oauthserver.core.event.AuthEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Trzeci słuchacz {@link AuthEvent} — log bezpieczeństwa. Cały backend miał wcześniej
 * DOKŁADNIE trzy wywołania loggera (wszystkie w seederze danych demo), więc jedynym śladem
 * po zdarzeniach bezpieczeństwa była tabela audytu — niedostępna dla zewnętrznego SIEM-u
 * i milcząca, gdy baza jest niedostępna.
 * <p>
 * Poziom celowo zróżnicowany: reuse detection i rewokacja to WARN (rzeczy, na które ktoś
 * powinien zareagować), reszta to INFO.
 */
@Component
public class SecurityEventLogger {

    private static final Logger log = LoggerFactory.getLogger("security.audit");

    @EventListener
    public void onEvent(AuthEvent event) {
        switch (event) {
            case AuthEvent.ReuseDetected e -> log.warn(
                    "event={} clientId={} userId={} familyId={} — wykryto ponowne użycie refresh tokena, unieważniono rodzinę",
                    e.type(), e.clientId(), e.userId(), e.familyId());
            case AuthEvent.TokenRevoked e -> log.warn("event={} clientId={} userId={} tokenType={} reason={}",
                    e.type(), e.clientId(), e.userId(), e.tokenType(), e.reason());
            case AuthEvent.LoginFailed e -> log.warn("event={} username={}", e.type(), e.username());
            case AuthEvent.KeyRotated e -> log.info("event={} newKid={} previousKid={}",
                    e.type(), e.newKid(), e.previousKid());
            case AuthEvent.TokenIssued e -> log.info("event={} clientId={} userId={} grantType={} jti={}",
                    e.type(), e.clientId(), e.userId(), e.grantType(), e.jti());
            case AuthEvent.LoginSucceeded e -> log.info("event={} username={} userId={}",
                    e.type(), e.username(), e.userId());
            case AuthEvent.ConsentGranted e -> log.info("event={} clientId={} userId={}",
                    e.type(), e.clientId(), e.userId());
        }
    }
}
