package com.oauthserver.flows.authorize;

import com.oauthserver.core.model.AuthorizationSession;

/**
 * Wynik próby logowania w kontekście konkretnej sesji /authorize. Sealed, żeby kontroler
 * musiał obsłużyć każdy przypadek — wcześniej rozróżnienie "zablokowany" vs "złe hasło"
 * żyło w kontrolerze jako ciąg ifów.
 */
public sealed interface LoginOutcome {

    /** Uwierzytelniono; sesja jest już zapisana ze związanym userId. */
    record Success(AuthorizationSession session) implements LoginOutcome {
    }

    /** Zły login albo złe hasło — celowo NIE rozróżniamy (enumeracja użytkowników). */
    record InvalidCredentials() implements LoginOutcome {
    }

    /** Przekroczony limit nieudanych prób dla tej nazwy użytkownika. */
    record LockedOut() implements LoginOutcome {
    }
}
