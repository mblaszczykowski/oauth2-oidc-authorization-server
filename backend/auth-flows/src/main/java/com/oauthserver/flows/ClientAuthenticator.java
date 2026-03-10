package com.oauthserver.flows;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.SecretVerifier;

import java.util.Optional;

/** Client authentication at /token (client_secret_basic/post, or "none" for public+PKCE) —
 *  shared across all three grant types, so it's factored out of the Template Method. */
public final class ClientAuthenticator {

    private final ClientRepository clientRepository;
    private final SecretVerifier secretVerifier;

    /**
     * A dummy hash with a real Argon2id cost, verified against on EVERY call — even when
     * client_id doesn't exist, or belongs to a public client with no hash of its own. Same
     * principle as {@code AuthorizationRequestService.dummyPasswordHash}: without this, an
     * unknown client_id returned instantly while a known confidential client with a wrong
     * secret paid the full Argon2id cost — a single-request-readable client-enumeration oracle
     * on /token, /token/introspect and /token/revoke (found during a manual audit).
     */
    private final String dummyClientSecretHash;

    public ClientAuthenticator(ClientRepository clientRepository, SecretVerifier secretVerifier) {
        this.clientRepository = clientRepository;
        this.secretVerifier = secretVerifier;
        this.dummyClientSecretHash = secretVerifier.encode("dummy-secret-for-constant-time-client-auth");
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
        Optional<Client> maybeClient = clientRepository.findByClientId(clientId);

        // The secret is ALWAYS verified against SOME hash — the client's real one if it has
        // one, dummyClientSecretHash otherwise — so an unknown client_id costs exactly as much
        // as a known confidential client with a wrong secret. Computed unconditionally, before
        // branching on whether the client was even found.
        String hashToCheck = maybeClient.map(Client::clientSecretHash).orElse(dummyClientSecretHash);
        boolean secretMatches = secretVerifier.matches(clientSecret, hashToCheck);

        if (maybeClient.isEmpty()) {
            throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
        }
        Client client = maybeClient.get();
        if (client.confidential() && !secretMatches) {
            throw new OAuthException(OAuthErrorCode.INVALID_CLIENT, GENERIC_AUTH_FAILURE);
        }
        return client;
    }
}
