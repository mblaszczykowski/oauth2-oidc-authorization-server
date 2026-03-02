# ADR-0004: PKCE obowiązkowe dla wszystkich klientów, wyłącznie S256

## Status
Zaakceptowane

## Kontekst
RFC 7636 (PKCE) było projektowane pod public clients (SPA, mobile), które nie mogą bezpiecznie
przechowywać `client_secret`. Confidential clients tradycyjnie polegają wyłącznie na
`client_secret` przy wymianie kodu na token.

## Decyzja
PKCE jest wymagane dla **każdego** klienta, niezależnie od tego czy jest confidential czy public,
i akceptowany jest wyłącznie `code_challenge_method=S256` — `plain` jest jawnie odrzucane w
`PkceValidationHandler`.

Uzasadnienie:
1. **Obrona w głębi.** `client_secret` może wyciekać (błędna konfiguracja, log injection,
   kompromitacja serwera aplikacji klienckiej) niezależnie od tego, czy klient formalnie jest
   "confidential". PKCE wiąże konkretną wymianę kodu z konkretną przeglądarką/sesją niezależnie
   od tego, czy sekret wyciekł.
2. **Zgodność z kierunkiem OAuth 2.1**, które czyni PKCE obowiązkowym dla authorization code flow
   bez rozróżniania typu klienta.
3. `plain` chroni tylko przed atakującym, który NIE widział oryginalnego żądania do `/authorize`
   — w praktyce niewiele realnych ataków blokuje, a jednocześnie każdy klient dziś potrafi policzyć
   SHA-256 (nawet najprostsze mobile SDK), więc koszt wymagania S256 jest bliski zeru.

## Konsekwencje
- Każdy klient (nawet backend-to-backend confidential) musi generować `code_verifier`/
  `code_challenge` przy każdym `/authorize`. To dodatkowa linijka kodu integrującego, nie
  architektoniczny problem.
- `client_credentials` (bez usera, bez `/authorize`) nie jest tym dotknięty — PKCE dotyczy
  wyłącznie authorization code flow.
