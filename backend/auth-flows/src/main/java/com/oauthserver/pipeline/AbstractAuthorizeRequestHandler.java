package com.oauthserver.pipeline;

public abstract class AbstractAuthorizeRequestHandler implements AuthorizeRequestHandler {

  private AuthorizeRequestHandler next;

  public final AbstractAuthorizeRequestHandler linkWith(AbstractAuthorizeRequestHandler next) {
    this.next = next;
    return next;
  }

  @Override
  public final void handle(AuthorizeRequestContext context) {
    doHandle(context);
    if (next != null) {
      next.handle(context);
    }
  }

  protected abstract void doHandle(AuthorizeRequestContext context);
}
