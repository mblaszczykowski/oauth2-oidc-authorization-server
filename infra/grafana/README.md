# Grafana dashboard

Import: Grafana → Dashboards → Import → paste `oauth-server-dashboard.json`.
Needs a Prometheus data source scraping `/actuator/prometheus`.

Example scrape config:

```yaml
scrape_configs:
  - job_name: oauth-server
    metrics_path: /actuator/prometheus
    static_configs:
      - targets: ['localhost:8080']
```

## What's worth watching

`oauth_reuse_detected_total` is the single most important metric in the whole dashboard. It only
fires when a rotated refresh token gets used again, meaning two parties are holding the same
token. Any non-zero reading is worth looking into.

`oauth_keys_rotated_total` is the opposite case: what's alarming is a flat line, not a spike. No
growth for a month means rotation quietly stopped working, and that's the kind of failure nobody
notices until every key has expired.

Read the `/token` latency panel with Argon2id in mind, since it deliberately dominates the time
budget. If that curve's shape changes without a corresponding change to the Argon2 parameters,
it's usually a sign of a regression in signing-key resolution — see `perf/README.md`.
