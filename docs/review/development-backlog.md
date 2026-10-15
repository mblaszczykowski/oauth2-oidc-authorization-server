# Kierunki dalszego rozwoju

Potwierdzone usterki bieżących funkcji i ich naprawy są zebrane w [raporcie](README.md). Poniższe propozycje rozszerzają projekt portfolio. Nie są deklaracją istniejącego obejścia uprawnień ani częścią zakończonych napraw.

| Obszar | Propozycja | Warunek uzasadniający wdrożenie |
|---|---|---|
| Model zasobów | Audience wskazujące konkretne API, resource indicators i testy izolacji zasobów | Integracja z niezależnymi resource servers |
| Użytkownicy | MFA, odzyskiwanie kont, wycofanie zgód i lista sesji/tokenów użytkownika | Rozbudowa demonstracji do systemu kont |
| Klucze | Wersjonowanie KEK, automatyczne re-encryption i procedura awaryjnego wycofania | Produkcyjny cykl zarządzania sekretami |
| Wiele instancji | Wspólny limiter/gateway, dystrybucja zdarzeń i odtwarzanie streamu z historii | Uruchomienie wielu replik |
| Audyt administratora | Rozbudowany model actor/target/result dla CRUD klientów i zmian uprawnień | Obsługa zespołu operatorów i szerszego API administracyjnego |
| SPA | BFF z cookie HttpOnly lub świadoma polityka tokenów w pamięci | Publiczny produkcyjny panel administracyjny |
| Hosting frontend | Nagłówki CSP i Referrer-Policy na docelowym hostingu obu SPA | Wybór rzeczywistego hostingu; nagłówki backendu nie obejmują innego originu |
| Obserwowalność | Rozproszony tracing, bezpieczna korelacja procesu autoryzacji i metryki odrzuconych zdarzeń SSE | Operowanie usługą z wymaganiami dostępności |
| Zbiory danych | Paginacja klientów/kluczy, projekcja originów CORS i retencja w partiach | Większa liczba klientów i dłuższy okres działania |
| Jakość protokołu | Oficjalny conformance suite, zapis wersji i wyników, kolejne kontrakty z zewnętrznymi SDK | Chęć deklarowania określonego profilu zgodności |
| Wydajność | Osobne profile obciążenia każdego grantu, współbieżnych urządzeń i wielu instancji | Publikacja wyników i określanie pojemności usługi |
| Dostępność | Audyt czytnikiem ekranu, pomiar kontrastu, testy fokusu i obu motywów | Deklaracja poziomu zgodności WCAG |
| Interfejs | Pełna lokalizacja, formatowanie dat według locale i dalsze dopracowanie komunikatów | Wyjście poza anglojęzyczną demonstrację |
| Odporność operacyjna | Automatyczne backupy i udokumentowany test odtworzenia danych | Uruchomienie poza lokalnym środowiskiem portfolio |

Istniejące testy przeglądarkowe obejmują podstawowe ścieżki logowania, zgody, zapamiętanej zgody, odświeżania, streamu i wylogowania. Ich rozszerzanie powinno wynikać z dodanych zachowań i rzeczywistych regresji, a nie z samej liczby testów.
