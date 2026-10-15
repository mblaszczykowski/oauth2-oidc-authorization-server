// k6 load test — token-issuance throughput.
//
//   docker compose -f ../infra/docker-compose.yml up -d
//   k6 run perf/token-throughput.js
//
// Measures the client_credentials grant, because it isolates EXACTLY the hot cryptographic path:
// client authentication (Argon2id) + signing-key resolution + JWT signing,
// with no browser session and no refresh-token rotation.
//
// Key finding from profiling: before caching the key material, EVERY token issuance
// did a round-trip to the database + AES-GCM decryption + KeyFactory.generatePrivate() (parsing
// PKCS#8 with CRT parameters). That was the dominant cost, not the signing itself.

import http from 'k6/http'
import { check } from 'k6'
import { Trend } from 'k6/metrics'
import encoding from 'k6/encoding'

const tokenLatency = new Trend('token_latency', true)

export const options = {
  scenarios: {
    warmup: {
      executor: 'constant-vus',
      vus: 5,
      duration: '15s',
      gracefulStop: '5s',
    },
    ramp: {
      executor: 'ramping-vus',
      startTime: '20s',
      startVUs: 10,
      stages: [
        { duration: '30s', target: 50 },
        { duration: '60s', target: 50 },
        { duration: '15s', target: 0 },
      ],
    },
  },
  thresholds: {
    // Argon2id is DELIBERATELY slow (m=16MiB, t=2), so client authentication dominates the
    // time budget. The thresholds are set for that cost, not for a "bare JWT signature".
    http_req_failed: ['rate<0.01'],
    token_latency: ['p(95)<500', 'p(99)<1000'],
    checks: ['rate>0.99'],
  },
}

const BASE_URL = __ENV.BASE_URL || 'http://localhost:8080'
const CLIENT_ID = __ENV.CLIENT_ID || 'service-client'
const CLIENT_SECRET = __ENV.CLIENT_SECRET || 'service-secret'

export default function () {
  const res = http.post(
    `${BASE_URL}/token`,
    {
      grant_type: 'client_credentials',
      scope: 'reports:read',
    },
    {
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${encoding.b64encode(`${formEncode(CLIENT_ID)}:${formEncode(CLIENT_SECRET)}`)}`,
      },
      tags: { name: 'POST /token' },
    },
  )

  tokenLatency.add(res.timings.duration)

  check(res, {
    'status 200': (r) => r.status === 200,
    'returned access_token': (r) => r.status === 200 && Boolean(r.json('access_token')),
    'token_type Bearer': (r) => r.status === 200 && r.json('token_type') === 'Bearer',
    // Cache-Control: no-store is required by RFC 6749 §5.1 — we check it while we're at it,
    // because a header regression wouldn't show up as anything else.
    'Cache-Control no-store': (r) => (r.headers['Cache-Control'] || '').includes('no-store'),
  })
}

function formEncode(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) =>
    `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  )
}
