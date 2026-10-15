import { request } from '@playwright/test'
export default async function globalSetup() {
  const api = await request.newContext({ timeout: 5000 })
  try {
    const response = await api.get('http://localhost:8080/.well-known/openid-configuration')
    if (!response.ok()) throw new Error(`Discovery returned HTTP ${response.status()}`)
    const discovery: unknown = await response.json()
    if (
      !discovery ||
      typeof discovery !== 'object' ||
      !('issuer' in discovery) ||
      discovery.issuer !== 'http://localhost:8080'
    ) {
      throw new Error('Discovery issuer must match http://localhost:8080')
    }
  } catch (error) {
    throw new Error(
      'OAuth E2E requires the authorization server running separately on http://localhost:8080 with the demo profile and seeded test accounts. Start it before npm run test:e2e.',
      { cause: error },
    )
  } finally {
    await api.dispose()
  }
}
