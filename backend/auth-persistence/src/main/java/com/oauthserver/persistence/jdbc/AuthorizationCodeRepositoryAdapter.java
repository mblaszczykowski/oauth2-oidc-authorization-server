package com.oauthserver.persistence.jdbc;

import com.oauthserver.core.model.AuthorizationCode;
import com.oauthserver.core.model.CodeChallengeMethod;
import com.oauthserver.core.port.AuthorizationCodeRepository;
import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Component
public class AuthorizationCodeRepositoryAdapter implements AuthorizationCodeRepository {

  private static final RowMapper<AuthorizationCode> ROW_MAPPER =
      (rs, rowNum) ->
          new AuthorizationCode(
              UUID.fromString(rs.getString("id")),
              rs.getString("code_hash"),
              rs.getString("client_id"),
              UUID.fromString(rs.getString("user_id")),
              rs.getString("redirect_uri"),
              Set.of((String[]) rs.getArray("scope").getArray()),
              rs.getString("code_challenge"),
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

    jdbcTemplate.update(
        connection -> {
          var ps =
              connection.prepareStatement(
                  """
                    INSERT INTO authorization_codes
                        (id, code_hash, client_id, user_id, redirect_uri, scope, code_challenge,
                         code_challenge_method, nonce, auth_time, used, expires_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """);
          ps.setObject(1, code.id());
          ps.setString(2, code.codeHash());
          ps.setString(3, code.clientId());
          ps.setObject(4, code.userId());
          ps.setString(5, code.redirectUri());
          ps.setArray(6, connection.createArrayOf("text", code.scope().toArray(new String[0])));
          ps.setString(7, code.codeChallenge());
          ps.setString(8, code.codeChallengeMethod().name());
          ps.setString(9, code.nonce());
          ps.setTimestamp(10, Timestamp.from(code.authTime()));
          ps.setBoolean(11, code.used());
          ps.setTimestamp(12, Timestamp.from(code.expiresAt()));
          ps.setTimestamp(13, Timestamp.from(code.createdAt()));
          return ps;
        });
    return code;
  }

  @Override
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public Optional<AuthorizationCode> consumeByCodeHash(String codeHash) {

    List<AuthorizationCode> rows =
        jdbcTemplate.query(
            """
                UPDATE authorization_codes
                SET used = true
                WHERE code_hash = ? AND used = false AND expires_at > now()
                RETURNING id, code_hash, client_id, user_id, redirect_uri, scope, code_challenge,
                          code_challenge_method, nonce, auth_time, used, expires_at, created_at
                """,
            ROW_MAPPER,
            codeHash);
    return rows.stream().findFirst();
  }
}
