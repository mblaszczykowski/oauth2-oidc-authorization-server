package com.oauthserver.pipeline;

/** Klasyczna implementacja GoF Chain of Responsibility: każdy handler trzyma referencję do
 *  następnego ogniwa i sam decyduje, czy je wywołać (czyli czy przepuścić request dalej). */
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
