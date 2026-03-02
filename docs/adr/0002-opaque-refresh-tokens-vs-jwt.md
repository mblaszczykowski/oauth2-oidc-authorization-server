# ADR-0002: Refresh token jako opaque losowy token, nie JWT

## Status
Zaakceptowane

## Kontekst
Access tokeny są JWT (samopodpisujące się, resource server weryfikuje bez roundtripu do bazy).
Refresh tokeny mogłyby być zrobione tak samo — ale mają zupełnie inne wymagania.

## Decyzja
Refresh token to losowy, 256-bitowy opaque string (`Hashes.randomToken()`), przechowywany w
Postgresie jako hash (HMAC-SHA256) — nigdy jako JWT.

Powody:
1. **Reuse detection wymaga stanu.** Żeby wykryć, że zrotowany token został użyty ponownie
   (plan.md §6.4), serwer i tak musi trzymać w bazie cały łańcuch (`family_id`, `parent_token_id`,
   `revoked`). Samopodpisujący się JWT nie daje niczego w zamian za tę złożoność — trzeba by i tak
   sprawdzać stan w bazie przy każdym użyciu.
2. **Refresh tokeny żyją długo** (dni/tygodnie) — zbyt długo, żeby polegać na samej kryptografii
   bez możliwości natychmiastowego unieważnienia. Opaque token + baza = unieważnienie jest
   natychmiastowe i tanie (jeden UPDATE), bez czekania na wygaśnięcie jak przy JWT blacklist.
3. Refresh token nigdy nie jest odczytywany poza serwerem (w przeciwieństwie do access tokena,
   który resource server musi zweryfikować samodzielnie) — więc nie ma żadnej korzyści z tego, że
   niósłby ze sobą czytelne claimy.

## Konsekwencje
- Każde użycie refresh tokena to zapytanie do Postgresa (`SELECT ... FOR UPDATE`) — nieunikniony
  koszt w zamian za reuse detection. Akceptowalne: refresh happens rzadko (raz na ~10 min per
  access token TTL), nie na każdym requeście.
- Brak samodzielnej weryfikowalności — ale to nie jest potrzebne, bo jedynym konsumentem refresh
  tokena jest ten sam serwer, który go wydał.
