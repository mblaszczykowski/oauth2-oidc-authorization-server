package com.oauthserver.pipeline;

/** Chain of Responsibility (ADR-0006): each handler can break the chain by throwing
 *  {@link com.oauthserver.core.exception.OAuthException}, or pass the request further along. */
public interface AuthorizeRequestHandler {
    void handle(AuthorizeRequestContext context);
}
