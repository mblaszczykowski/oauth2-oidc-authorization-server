package com.oauthserver.flows;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.SecretVerifier;

/** Client authentication at /token (client_secret_basic/post, or "none" for public+PKCE) —
 *  shared across all three grant types, so it's factored out of the Template Method. */
public final class ClientAuthenticator {

    private final ClientRepository clientRepository;
    private final SecretVerifier secretVerifier;

    public ClientAuthenticator(ClientRepository clientRepository, SecretVerifier secretVerifier) {
        this.clientRepository = clientRepository;
        this.secretVerifier = secretVerifier;
    }

    // One, deliberately identical message for "unknown client_id" and "wrong secret" — RFC
    // 6749 §5.2 doesn't distinguish these cases, and differing error_description content
    // would be a client-enumeration oracle (found during a manual audit: two different texts
    // revealed whether a given client_id existed at all, even though the "error" field was
    // the same).
    private static final String GENERIC_AUTH_FAILURE = "Unknown client or invalid credentials";

    /**
     * Variant for /token/introspect and /token/revoke: requires a confidential client. A
     * public client authenticates with just its client_id (public by definition), so allowing
     * it here would mean anyone who knows an SPA's client_id could probe and revoke tokens.
     * RFC 7009 §2.1 and RFC 7662 §2.1 both assume an authenticated caller.
     */
    public Client authenticateConfidential(String clientId, String clientSecret) {
        Client client = authenticate(clientId, clientSecret);
        if (!client.confidential()) {
            throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
        }
        return client;
    }

    public Client authenticate(String clientId, String clientSecret) {
        if (clientId == null || clientId.isBlank()) {
            throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
        }
        Client client = clientRepository.findByClientId(clientId)
                .orElseThrow(() -> new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE));

        if (client.confidential()) {
            if (clientSecret == null || client.clientSecretHash() == null
                    || !secretVerifier.matches(clientSecret, client.clientSecretHash())) {
                throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
            }
        }
        return client;
    }
}
