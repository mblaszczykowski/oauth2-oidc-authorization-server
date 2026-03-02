# Testy wydajnościowe

## Uruchomienie

```bash
cd infra && docker compose up -d && cd ..
k6 run perf/token-throughput.js
```

Wymaga profilu `demo` po stronie serwera (zasiewa `service-client`/`service-secret`).

## Co jest mierzone i dlaczego akurat to

`client_credentials` izoluje gorącą ścieżkę kryptograficzną — uwierzytelnienie klienta,
rozwiązanie klucza podpisującego i podpis JWT — bez hałasu sesji przeglądarki i rotacji
refresh tokenów.

**Argon2id dominuje budżet czasu.** To nie jest problem do naprawienia: parametry
(m=16 MiB, t=2) są celowe. Oznacza to jednak, że liczby z tego testu mówią głównie o koszcie
uwierzytelniania klienta, a nie o koszcie samego podpisu JWT — i tak należy je czytać.

Drugą pozycją, przed wprowadzeniem cache'a materiału klucza, było `resolveActiveSigningKey()`:
odczyt z bazy + odszyfrowanie AES-GCM + `KeyFactory.generatePrivate()` przy **każdym** wydaniu
tokena. Ten sam test uruchomiony przed i po tej zmianie jest najprostszym sposobem, żeby to
pokazać.

## Uczciwa uwaga metodologiczna

Uruchomienie na laptopie deweloperskim, z bazą w kontenerze na tym samym hoście, mierzy
możliwości tego laptopa — nie serwera. Publikowanie takich liczb jako „wydajność systemu"
byłoby mylące. Wartość jest **relatywna**: ten sam scenariusz przed i po zmianie.
