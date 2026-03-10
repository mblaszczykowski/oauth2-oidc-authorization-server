package com.oauthserver.pipeline;

import com.oauthserver.core.model.Client;
import com.oauthserver.core.model.CodeChallengeMethod;

import java.util.Set;

/**
 * Data carrier passed through the whole /authorize validation chain. The "raw*" fields are
 * the raw request parameters; the "resolved" fields are filled in by successive handlers as
 * validation progresses (e.g. {@code resolvedClient} only appears after
 * {@link ClientValidationHandler}).
 */
public final class AuthorizeRequestContext {

    private final String clientId;
    private final String redirectUri;
    private final String responseType;
    private final String rawScope;
    private final String state;
    private final String codeChallenge;
    private final String rawCodeChallengeMethod;
    private final String nonce;

    private Client resolvedClient;
    private Set<String> requestedScope;
    private CodeChallengeMethod codeChallengeMethod;

    public AuthorizeRequestContext(String clientId, String redirectUri, String responseType, String rawScope,
                                    String state, String codeChallenge, String rawCodeChallengeMethod, String nonce) {
        this.clientId = clientId;
        this.redirectUri = redirectUri;
        this.responseType = responseType;
        this.rawScope = rawScope;
        this.state = state;
        this.codeChallenge = codeChallenge;
        this.rawCodeChallengeMethod = rawCodeChallengeMethod;
        this.nonce = nonce;
    }

    public String clientId() {
        return clientId;
    }

    public String redirectUri() {
        return redirectUri;
    }

    public String responseType() {
        return responseType;
    }

    public String rawScope() {
        return rawScope;
    }

    public String state() {
        return state;
    }

    public String codeChallenge() {
        return codeChallenge;
    }

    public String rawCodeChallengeMethod() {
        return rawCodeChallengeMethod;
    }

    public String nonce() {
        return nonce;
    }

    public Client resolvedClient() {
        return resolvedClient;
    }

    void setResolvedClient(Client resolvedClient) {
        this.resolvedClient = resolvedClient;
    }

    public Set<String> requestedScope() {
        return requestedScope;
    }

    void setRequestedScope(Set<String> requestedScope) {
        this.requestedScope = requestedScope;
    }

    public CodeChallengeMethod codeChallengeMethod() {
        return codeChallengeMethod;
    }

    void setCodeChallengeMethod(CodeChallengeMethod codeChallengeMethod) {
        this.codeChallengeMethod = codeChallengeMethod;
    }
}
