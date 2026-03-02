package com.oauthserver.core.port;

import com.oauthserver.core.model.RefreshToken;
import com.oauthserver.core.model.RevocationReason;

import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository {

    RefreshToken save(RefreshToken token);

    /** Blokuje wiersz ({@code SELECT ... FOR UPDATE}) na czas otwartej transakcji wołającego —
     *  niezbędne, żeby rotacja + reuse detection (plan.md §6.4) była bezpieczna przy współbieżnych
     *  requestach z tym samym tokenem. Używać TYLKO gdy zaraz potem wołający sam modyfikuje ten
     *  konkretny wiersz w TEJ SAMEJ transakcji — {@link #revokeFamily} działa w NIEZALEŻNEJ
     *  transakcji (REQUIRES_NEW) i próba zaktualizowania w niej wiersza zablokowanego tu
     *  spowoduje zakleszczenie (błąd znaleziony i naprawiony przy audycie — patrz
     *  {@link #findByTokenHash}, który do rewokacji admina jest właściwym wyborem). */
    Optional<RefreshToken> findByTokenHashForUpdate(String tokenHash);

    /** Zwykły odczyt, BEZ blokady — do jednorazowego sprawdzenia/rewokacji (RFC 7009), gdzie nie
     *  potrzeba (i nie wolno, patrz {@link #findByTokenHashForUpdate}) trzymać locka w poprzek
     *  wywołania {@link #revokeFamily}. */
    Optional<RefreshToken> findByTokenHash(String tokenHash);

    /** Dołącza do transakcji wołającego — używać, gdy rewokacja MA zostać cofnięta razem z nią
     *  (np. stary token przy rotacji: nieudana rotacja nie powinna unieważnić starego tokena).
     *  Gdy rewokacja musi przeżyć odrzucenie żądania, użyć {@link #revokeIndependently}. */
    void markRevoked(UUID tokenId, RevocationReason reason);

    /** Rewokacja w NIEZALEŻNEJ transakcji (REQUIRES_NEW) — przeżywa rollback wołającego.
     *  Dla ścieżek, które oznaczają token i zaraz potem rzucają wyjątkiem odrzucającym żądanie.
     *  @return liczba faktycznie zmienionych wierszy (0 jeśli token był już unieważniony) */
    int revokeIndependently(UUID tokenId, RevocationReason reason);

    /** Unieważnia WSZYSTKIE nie-unieważnione tokeny w rodzinie — reuse detection. Działa w
     *  NIEZALEŻNEJ transakcji, więc przeżywa rollback wołającego.
     *  <p>
     *  KONTRAKT WOŁAJĄCEGO: nie wolno trzymać blokady {@code FOR UPDATE} na żadnym
     *  NIE-unieważnionym wierszu tej rodziny — transakcja wewnętrzna zablokowałaby się na
     *  blokadzie trzymanej przez własną transakcję zewnętrzną, a Postgres nie rozpozna tego jako
     *  deadlocku. {@link #findByTokenHashForUpdate} + ta metoda są bezpieczne tylko dlatego, że
     *  reuse detection blokuje wiersz, który JUŻ ma revoked = true. */
    int revokeFamily(UUID familyId, RevocationReason reason);
}
