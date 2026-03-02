# OpenID Foundation Conformance Suite

Konfiguracja do uruchomienia oficjalnego pakietu testów zgodności przeciwko tej instancji.

## Który profil

`oidcc-basic-certification-test-plan` — profil **Basic OP**: Authorization Code Flow,
`response_type=code`, `client_secret_basic`. To dokładnie to, co ten serwer implementuje.

Profile świadomie NIE uruchamiane, bo serwer ich nie obsługuje i nie udaje, że obsługuje:
`implicit`, `hybrid`, `form_post`, Dynamic Registration, `request_uri`.

## Wymaganie wstępne: publiczny issuer

Pakiet zgodności to usługa hostowana — musi dosięgnąć serwera. Lokalnie:

```bash
ngrok http 8080
# ustaw OAUTH_ISSUER na publiczny URL, inaczej discovery zwróci adresy localhost
OAUTH_ISSUER=https://<id>.ngrok.app docker compose -f infra/docker-compose.yml up -d
```

`OAUTH_ISSUER` musi być poprawny **przed** startem: dokument discovery buduje z niego wszystkie
adresy endpointów, a pakiet sprawdza, czy `issuer` dokładnie zgadza się z tym, o co pytał.

## Rejestracja klientów testowych

Pakiet wymaga dwóch klientów. Rejestrujemy przez Admin API (potrzebny `ADMIN_API_KEY`):

```bash
curl -X POST "$ISSUER/admin/clients" \
  -H "X-Admin-Api-Key: $ADMIN_API_KEY" \
  -H 'Content-Type: application/json' \
  -d @client-1.json
```

Zwrócony `clientSecret` pojawia się **tylko raz** — trafia do konfiguracji planu testowego.

## Znane odchylenia (przed uruchomieniem)

Uczciwie, żeby wyniki dało się od razu zinterpretować:

1. **PKCE jest wymagane dla WSZYSTKICH klientów** (ADR-0004), także confidential. Basic OP
   tego nie zakłada, więc przypadki testowe wysyłające żądanie bez `code_challenge` dostaną
   `invalid_request`. To świadome zaostrzenie ponad wymagania profilu, nie brak zgodności —
   ale w raporcie objawi się jako błąd i trzeba to skomentować.
2. **`scope` jest wymagane.** RFC 6749 §3.3 pozwala serwerowi zastosować scope domyślny;
   my odrzucamy puste żądanie, zamiast po cichu przyznawać pusty zakres.
3. **Brak Dynamic Client Registration** — klienty rejestruje się przez Admin API.

## Rejestrowanie wyników

Wynik przebiegu należy zapisać w `results/` razem z wersją pakietu i datą. Raport, który
pokazuje przechodzące testy **i objaśnione odchylenia**, jest wart więcej niż same zielone
znaczki — pokazuje, że autor rozumie, gdzie i dlaczego odbiega od profilu.
