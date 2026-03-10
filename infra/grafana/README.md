# Grafana dashboard

Import: Grafana → Dashboards → Import → paste `oauth-server-dashboard.json`.
Requires a Prometheus data source scraping `/actuator/prometheus`.

Example scrape config:

```yaml
scrape_configs:
  - job_name: oauth-server
    metrics_path: /actuator/prometheus
    static_configs:
      - targets: ['localhost:8080']
```

## What's worth watching

**`oauth_reuse_detected_total`** is the single most important metric in the whole set. It
only fires when a rotated refresh token is used again — i.e. when two parties are holding the
same token. Any non-zero reading deserves attention.

**`oauth_keys_rotated_total`** is the opposite: what's alarming is the ABSENCE of growth. A
flat line for over a month means rotation has stopped working — a failure that otherwise only
gets noticed once every key has expired.

Read the `/token` latency panel in context: Argon2id deliberately dominates the time budget.
A shape change in that curve without a change to the Argon2 parameters usually signals a
regression in signing-key resolution (see `perf/README.md`).
