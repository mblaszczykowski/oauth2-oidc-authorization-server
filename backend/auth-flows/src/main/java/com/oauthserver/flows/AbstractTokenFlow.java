package com.oauthserver.flows;

import org.springframework.transaction.annotation.Transactional;

/**
 * Template Method (ADR-0006): stały szkielet {@code validate -> authenticate -> authorize ->
 * buildTokens}, różnice per grant_type w konkretnych krokach. Generyki {@code <C, P>} (kontekst
 * flow, principal) zamiast wspólnego "worka" pól — każdy flow ma inny kształt danych
 * (authorization_code i refresh_token kończą się User-em, client_credentials samym Clientem).
 * <p>
 * Cała metoda jest {@code @Transactional}, bo część kroków (np. atomowe zużycie authorization
 * code, rotacja refresh tokena z {@code SELECT ... FOR UPDATE}) musi zamknąć się w jednej
 * transakcji DB — inaczej blokada wiersza zwalnia się przed zapisem nowego tokena.
 */
public abstract class AbstractTokenFlow<C, P> implements TokenGrantStrategy {

    // Celowo NIE "final": Spring musi wygenerować CGLIB-ową podklasę żeby w ogóle zadziałało
    // @Transactional (final method nie da się przechwycić proxy'em) — patrz podklasy w tym
    // pakiecie, też świadomie nie-final z tego samego powodu.
    @Transactional
    @Override
    public TokenResponse issueTokens(TokenRequest request) {
        C context = resolveGrant(request);
        P principal = authenticate(context);
        authorize(principal, context);
        return buildTokens(principal, context);
    }

    /**
     * Walidacja formalna, uwierzytelnienie klienta i POBRANIE/ZUŻYCIE zasobu (kodu, refresh
     * tokena). Nazwa mówi "resolve", nie "validate", bo ten krok ma SKUTKI UBOCZNE: pali
     * jednorazowy authorization code i zakłada blokadę wiersza trzymaną do końca transakcji.
     * Poprzednia nazwa sugerowała metodę bez efektów — a to właśnie założenie stało za
     * błędem, w którym odrzucenie żądania cofało zużycie kodu (ADR-0005).
     */
    protected abstract C resolveGrant(TokenRequest request);

    /** Ustalenie tożsamości, dla której wydajemy token (User dla auth_code/refresh, Client dla client_credentials). */
    protected abstract P authenticate(C context);

    /** Dodatkowa autoryzacja poza tym, co już sprawdzone w validate() (miejsce na przyszłe reguły biznesowe). */
    protected abstract void authorize(P principal, C context);

    protected abstract TokenResponse buildTokens(P principal, C context);
}
