package com.oauthserver.persistence.jdbc;

import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import com.oauthserver.core.util.Scopes;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Świadomie POZA JPA/Hibernate: {@code consumeByCodeHash} to jedyna operacja w systemie, gdzie
 * atomowość zależy od dokładnego SQL-a (UPDATE ... RETURNING pod jednym round-tripem do bazy,
 * plan.md §6.3) — JPA/Spring Data nie ma portowalnej abstrakcji na "UPDATE z RETURNING
 * zmapowanym na encję", więc prościej i bezpieczniej użyć tu JdbcTemplate wprost.
 */
@Component
public class AuthorizationCodeRepositoryAdapter implements AuthorizationCodeRepository {

    private static final RowMapper<AuthorizationCode> ROW_MAPPER = (rs, rowNum) -> new AuthorizationCode(
            UUID.fromString(rs.getString("id")),
            rs.getString("code_hash"),
            rs.getString("client_id"),
            UUID.fromString(rs.getString("user_id")),
            rs.getString("redirect_uri"),
            Scopes.parse(rs.getString("scope")),
            rs.getString("code_challenge"),
            // valueOf, nie fromWireValue: zapisujemy .name() ("S256"/"PLAIN"), a fromWireValue
            // oczekuje wartości z drutu ("S256"/"plain") — wiersz PLAIN nie dałby się odczytać.
            CodeChallengeMethod.valueOf(rs.getString("code_challenge_method")),
            rs.getString("nonce"),
            rs.getTimestamp("auth_time").toInstant(),
            rs.getBoolean("used"),
            rs.getTimestamp("expires_at").toInstant(),
            rs.getTimestamp("created_at").toInstant());

    private final JdbcTemplate jdbcTemplate;

    public AuthorizationCodeRepositoryAdapter(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public AuthorizationCode save(AuthorizationCode code) {
        jdbcTemplate.update("""
                INSERT INTO authorization_codes
                    (id, code_hash, client_id, user_id, redirect_uri, scope, code_challenge,
                     code_challenge_method, nonce, auth_time, used, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                code.id(), code.codeHash(), code.clientId(), code.userId(), code.redirectUri(),
                Scopes.serialize(code.scope()), code.codeChallenge(), code.codeChallengeMethod().name(),
                code.nonce(), Timestamp.from(code.authTime()), code.used(),
                Timestamp.from(code.expiresAt()), Timestamp.from(code.createdAt()));
        return code;
    }

    /**
     * REQUIRES_NEW jest tu równie krytyczne jak sam atomowy UPDATE. JdbcTemplate bez własnej
     * transakcji dołącza do transakcji wołającego ({@code AbstractTokenFlow.issueTokens()} jest
     * {@code @Transactional}), więc KAŻDA walidacja odrzucająca żądanie PO zużyciu kodu
     * (niezgodny client_id, redirect_uri, PKCE) cofała też samo zużycie — kod stawał się z
     * powrotem ważny i dawał atakującemu nieograniczoną liczbę prób zamiast jednej
     * (potwierdzone empirycznie: used_after_rollback=false, reconsumable=true).
     * Zużycie kodu musi być trwałe niezależnie od wyniku wymiany. Patrz ADR-0005.
     */
    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Optional<AuthorizationCode> consumeByCodeHash(String codeHash) {
        // WHERE used = false AND expires_at > now() w jednym atomowym stwierdzeniu — pod współbieżnością
        // dokładnie jedno wywołanie z tym samym code_hash dostanie tu wiersz zwrotny (plan.md §6.3).
        List<AuthorizationCode> rows = jdbcTemplate.query("""
                UPDATE authorization_codes
                SET used = true
                WHERE code_hash = ? AND used = false AND expires_at > now()
                RETURNING id, code_hash, client_id, user_id, redirect_uri, scope, code_challenge,
                          code_challenge_method, nonce, auth_time, used, expires_at, created_at
                """, ROW_MAPPER, codeHash);
        return rows.stream().findFirst();
    }
}
