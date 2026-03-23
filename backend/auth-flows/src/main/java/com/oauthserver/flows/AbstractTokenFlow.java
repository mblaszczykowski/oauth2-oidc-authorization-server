package com.oauthserver.flows;

import com.oauthserver.core.event.AuthEvent;
import com.oauthserver.core.event.AuthEventPublisher;
import java.time.Clock;
import org.springframework.transaction.annotation.Transactional;

public abstract class AbstractTokenFlow<C, P> implements TokenGrantStrategy {

  protected final AuthEventPublisher eventPublisher;
  protected final Clock clock;

  protected AbstractTokenFlow(AuthEventPublisher eventPublisher, Clock clock) {
    this.eventPublisher = eventPublisher;
    this.clock = clock;
  }

  @Transactional
  @Override
  public TokenResponse issueTokens(TokenRequest request) {
    C context = resolveGrant(request);
    P principal = authenticate(context);
    authorize(principal, context);
    return buildTokens(principal, context);
  }

  protected final void publishTokenIssued(
      String clientId, String userId, String jti, String grantType) {
    eventPublisher.publish(
        new AuthEvent.TokenIssued(clientId, userId, jti, grantType, clock.instant()));
  }

  protected abstract C resolveGrant(TokenRequest request);

  protected abstract P authenticate(C context);

  protected abstract void authorize(P principal, C context);

  protected abstract TokenResponse buildTokens(P principal, C context);
}
