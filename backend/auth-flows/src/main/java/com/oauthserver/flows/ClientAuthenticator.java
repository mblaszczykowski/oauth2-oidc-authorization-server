package com.oauthserver.flows;

import com.oauthserver.core.exception.OAuthErrorCode;
import com.oauthserver.core.exception.OAuthException;
import com.oauthserver.core.model.Client;
import com.oauthserver.core.port.ClientRepository;
import com.oauthserver.core.port.SecretVerifier;

/** Autentykacja klienta na /token (client_secret_basic/post, albo "none" dla public+PKCE) —
 *  wspólna dla wszystkich trzech grant types, więc wydzielona poza Template Method. */
public final class ClientAuthenticator {

    private final ClientRepository clientRepository;
    private final SecretVerifier secretVerifier;

    public ClientAuthenticator(ClientRepository clientRepository, SecretVerifier secretVerifier) {
        this.clientRepository = clientRepository;
        this.secretVerifier = secretVerifier;
    }

    // Jeden, celowo identyczny komunikat dla "nieznany client_id" i "zły sekret" — RFC 6749 §5.2
    // nie rozróżnia tych przypadków, a rozróżnianie treści error_description byłoby client
    // enumeration oracle (wykryte przy ręcznym audycie: dwa różne teksty ujawniały, czy dany
    // client_id w ogóle istnieje, mimo że pole "error" było takie samo).
    private static final String GENERIC_AUTH_FAILURE = "Nieznany klient albo błędne dane uwierzytelniające";

    /**
     * Wariant dla /token/introspect i /token/revoke: wymaga klienta confidential. Public client
     * uwierzytelnia się samym client_id (z definicji publicznym), więc dopuszczenie go tutaj
     * oznaczałoby, że każdy, kto zna client_id SPA, może sondować i unieważniać tokeny.
     * RFC 7009 §2.1 i RFC 7662 §2.1 zakładają uwierzytelnionego wołającego.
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
