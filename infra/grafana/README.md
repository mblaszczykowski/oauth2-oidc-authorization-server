# Grafana dashboard

Import: Grafana → Dashboards → Import → paste `oauth-server-dashboard.json`.
Needs a Prometheus data source scraping the separate loopback management endpoint `http://localhost:8081/actuator/prometheus`.

Example scrape config:

```yaml
scrape_configs:
  - job_name: oauth-server
    metrics_path: /actuator/prometheus
    static_configs:
      - targets: ['localhost:8081']
```

## What's worth watching

`oauth_reuse_detected_total` is the single most important metric in the whole dashboard. It only
fires when a rotated refresh token gets used again, meaning two parties are holding the same
token. Any non-zero reading is worth looking into.

`oauth_keys_rotated_total` is the opposite case: what's alarming is a flat line, not a spike. No
growth for longer than the expected schedule is a reason to investigate the rotation task.

Read the `/token` latency panel with Argon2id in mind, since it deliberately dominates the time
budget. If that curve's shape changes without a corresponding change to the Argon2 parameters,
it's usually a sign of a regression in signing-key resolution — see `perf/README.md`.


The example assumes Prometheus runs on the host. For containerized monitoring use an explicitly private management network and the appropriate internal address; do not publish management to the internet. Application traffic remains on port 8080. HTTP latency histogram buckets are enabled in application.yml for the dashboard's p95/p99 queries.

The monthly rotation counter is a schedule check, not a key expiration check: an ACTIVE key has no scheduled expiry until rotation, while a RETIRING key stops verifying at activeUntil regardless of status-cleanup timing.
