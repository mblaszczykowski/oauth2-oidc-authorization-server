# ADR-0001: Implementacja od zera, bez spring-authorization-server

## Status
Zaakceptowane

## Kontekst
`spring-authorization-server` daje gotowy, produkcyjny serwer OAuth2/OIDC w kilkadziesiąt linii
konfiguracji. To rozsądny wybór w produkcji. Ten projekt ma jednak inny cel: portfolio na
stanowisko senior full-stack, gdzie liczy się pokazanie *zrozumienia*, dlaczego serwer autoryzacji
działa tak, jak działa — nie tylko umiejętność skonfigurowania gotowego rozwiązania.

## Decyzja
Cały protokół (walidacja `/authorize`, grant types, wydawanie i rotacja tokenów, JWKS, OIDC)
implementujemy sami. Spring Security jest użyty wyłącznie do: hashowania haseł/sekretów (Argon2id)
i CSRF na formularzach `/login`/`/consent`. Kryptografię niskopoziomową (podpisywanie JWT) robi
Nimbus JOSE+JWT — pisanie własnego RS256 nad `java.security` uznaliśmy za zbyt ryzykowne
(subtelne błędy kryptograficzne są łatwe do popełnienia i trudne do wykrycia) w stosunku do
wartości sygnału "zrobiłem to sam".

## Konsekwencje
- Więcej kodu do napisania i przetestowania niż przy `spring-authorization-server` — świadomy koszt.
- Pełna kontrola i zrozumienie każdego kroku protokołu, łatwość uzasadnienia dowolnej decyzji
  (np. dlaczego PKCE jest obowiązkowe także dla confidential clients — patrz ADR-0004).
- Ryzyko subtelnych błędów zgodności ze specyfikacją — zmitygowane testami (w tym integracyjnymi
  na realnym Postgresie) i planem przejścia przez OpenID Foundation Conformance Suite.
- W realnym projekcie produkcyjnym z presją czasową rekomendowalibyśmy `spring-authorization-server`
  zamiast tego podejścia — to jest jasno nazwane w README jako świadomy trade-off portfolio, nie
  rekomendacja "zawsze pisz to sam".
