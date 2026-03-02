# Acme Notes — demo client

Fikcyjna aplikacja trzeciej strony, która integruje się z serwerem autoryzacji jako
**public client**: żadnego `client_secret` w kodzie, PKCE (S256) jako jedyna obrona przed
przechwyceniem authorization code.

Pokazuje pełny przebieg: `/authorize` → login → zgoda → wymiana kodu → `/userinfo` →
rotacja refresh tokena → **symulacja kradzieży tokena** (ponowne użycie zrotowanego refresh
tokena, żeby zobaczyć reuse detection po stronie serwera).

## Uruchomienie

```bash
cd frontend && npm install
npm run dev:demo          # http://localhost:5174
```

Port musi być `5174` — dokładnie ten `redirect_uri` jest zarejestrowany dla `demo-client`,
a serwer robi dopasowanie string-to-string, bez normalizacji.

## Konfiguracja

| Zmienna | Domyślnie |
|---|---|
| `VITE_AUTH_SERVER` | `http://localhost:8080` |
| `VITE_CLIENT_ID` | `demo-client` |
| `VITE_REDIRECT_URI` | `http://localhost:5174/callback` |

## Wywoływane endpointy

`GET /authorize` · `POST /token` (authorization_code i refresh_token) · `GET /userinfo` ·
`POST /token/revoke`

## Czego ten klient świadomie NIE robi

Nie weryfikuje podpisu ID Tokena. Jest to zgodne z OIDC Core §3.1.3.7: token przychodzi
bezpośrednio z token endpointu po TLS, więc kanał jest zaufany. Claimy (`iss`, `aud`, `exp`,
`nonce`) są natomiast sprawdzane — patrz `validateIdToken` w `src/lib/oauth.ts`.

Tokeny trzymane są w `sessionStorage`: zakres karty, czyszczone przy zamknięciu, brak
persystencji między kartami. Nadal odczytywalne przez XSS — produkcyjną odpowiedzią jest BFF
z ciasteczkiem `httpOnly` albo tokeny w pamięci z cichym odświeżaniem. Poza zakresem demo.
