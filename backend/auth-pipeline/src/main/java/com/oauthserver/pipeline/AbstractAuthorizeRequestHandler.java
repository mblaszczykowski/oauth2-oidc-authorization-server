package com.oauthserver.pipeline;

/** Classic GoF Chain of Responsibility: each handler holds a reference to the next link and
 *  decides for itself whether to invoke it (i.e. whether to pass the request further along). */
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
