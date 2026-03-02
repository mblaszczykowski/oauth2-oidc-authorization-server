package com.oauthserver.pipeline;

/** Chain of Responsibility (ADR-0006): każdy handler może przerwać łańcuch rzucając
 *  {@link com.oauthserver.core.exception.OAuthException}, albo przepuścić dalej. */
public interface AuthorizeRequestHandler {
    void handle(AuthorizeRequestContext context);
}
