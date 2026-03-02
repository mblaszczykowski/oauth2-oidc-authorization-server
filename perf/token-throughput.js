// k6 load test — przepustowość wydawania tokenów.
//
//   docker compose -f ../infra/docker-compose.yml up -d
//   k6 run perf/token-throughput.js
//
// Mierzy grant client_credentials, bo izoluje DOKŁADNIE gorącą ścieżkę kryptograficzną:
// uwierzytelnienie klienta (Argon2id) + rozwiązanie klucza podpisującego + podpis JWT,
// bez sesji przeglądarki i bez rotacji refresh tokenów.
//
// Kluczowy wniosek z profilowania: przed cache'owaniem materiału klucza KAŻDE wydanie tokena
// robiło round-trip do bazy + odszyfrowanie AES-GCM + KeyFactory.generatePrivate() (parsowanie
// PKCS#8 z parametrami CRT). To był dominujący koszt, nie sam podpis.

import http from 'k6/http'
import { check } from 'k6'
import { Trend } from 'k6/metrics'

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
    // Argon2id jest CELOWO wolny (m=16MiB, t=2), więc uwierzytelnienie klienta dominuje
    // budżet czasu. Progi są ustawione pod ten koszt, a nie pod "goły podpis JWT".
    http_req_failed: ['rate<0.01'],
    token_latency: ['p(95)<500', 'p(99)<1000'],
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
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      scope: 'reports:read',
    },
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, tags: { name: 'POST /token' } },
  )

  tokenLatency.add(res.timings.duration)

  check(res, {
    'status 200': (r) => r.status === 200,
    'zwrócono access_token': (r) => Boolean(r.json('access_token')),
    'token_type Bearer': (r) => r.json('token_type') === 'Bearer',
    // Cache-Control: no-store jest wymagane przez RFC 6749 §5.1 — sprawdzamy przy okazji,
    // bo regresja nagłówka nie objawia się niczym innym.
    'Cache-Control no-store': (r) => (r.headers['Cache-Control'] || '').includes('no-store'),
  })
}
