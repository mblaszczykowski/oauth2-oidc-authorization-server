# Dashboard Grafany

Import: Grafana → Dashboards → Import → wklej `oauth-server-dashboard.json`.
Wymaga źródła danych Prometheus zbierającego z `/actuator/prometheus`.

Przykładowy scrape config:

```yaml
scrape_configs:
  - job_name: oauth-server
    metrics_path: /actuator/prometheus
    static_configs:
      - targets: ['localhost:8080']
```

## Co warto obserwować

**`oauth_reuse_detected_total`** to najważniejsza metryka w całym zestawie. Odpala się
wyłącznie wtedy, gdy zrotowany refresh token zostaje użyty ponownie — czyli gdy dwie strony
trzymają ten sam token. Każdy niezerowy odczyt zasługuje na uwagę.

**`oauth_keys_rotated_total`** jest odwrotnie: alarmujący jest BRAK wzrostu. Płaska linia
przez ponad miesiąc oznacza, że rotacja przestała działać — a to awaria, którą inaczej
zauważa się dopiero wtedy, gdy wygasną wszystkie klucze.

Panel latencji `/token` czyta się w kontekście: Argon2id celowo dominuje budżet czasu.
Zmiana kształtu tej krzywej bez zmiany parametrów Argon2 zwykle oznacza regresję
w rozwiązywaniu klucza podpisującego (patrz `perf/README.md`).
