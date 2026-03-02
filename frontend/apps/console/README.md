# MyAuth Console — panel administracyjny

Narzędzie operatora dla serwera autoryzacji. **Nie jest** klientem OAuth — nigdy nie
przechodzi przez `/authorize`; uwierzytelnia się kluczem API do `/admin/**`.

## Widoki

- **Dashboard** (`/dashboard`) — zarejestrowani klienci, trwały log audytu i strumień
  zdarzeń bezpieczeństwa na żywo (SSE). Kliknij „Symuluj kradzież tokena” w Acme Notes
  (`:5174`) i obserwuj `REUSE_DETECTED`.
- **JWT Inspector** (`/inspector`) — dekoduje dowolny JWT i opisuje jego claimy.
  Dekoduje, **nie weryfikuje** podpisu, i mówi o tym wprost na ekranie.

## Uruchomienie

```bash
cd frontend && npm install
VITE_ADMIN_API_KEY=<klucz> npm run dev:console    # http://localhost:5173
```

Klucz musi odpowiadać `ADMIN_API_KEY` po stronie serwera. Bez niego `/admin/**` odpowiada
401 — brak klucza po stronie serwera oznacza „zamknięte”, nie „otwarte”.

## Konfiguracja

| Zmienna | Domyślnie |
|---|---|
| `VITE_AUTH_SERVER` | `http://localhost:8080` |
| `VITE_ADMIN_API_KEY` | *(puste)* |

## Wywoływane endpointy

`GET /admin/clients` · `GET /admin/audit` · `GET /admin/events` (SSE)
