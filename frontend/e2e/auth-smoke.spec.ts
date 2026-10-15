import { expect, test, type Page } from '@playwright/test'
const authOrigin = 'http://localhost:8080'
const consoleOrigin = 'http://localhost:5173'
const demoOrigin = 'http://localhost:5174'
// These credentials exist only in the explicit demo profile and are never production defaults.
const accounts = {
  admin: { username: 'admin', password: 'admin1234' },
  demo: { username: 'demo', password: 'demo1234' },
}
function browserErrors(page: Page): string[] {
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  page.on('console', (message) => {
    if (message.type() === 'error' && /content security|refused to/i.test(message.text()))
      errors.push('Browser CSP violation')
  })
  return errors
}
async function signIn(
  page: Page,
  origin: string,
  account: keyof typeof accounts,
  forceConsent = false,
): Promise<boolean> {
  // Explicit prompt makes this test repeatable even when this demo account has prior consent in the database.
  if (forceConsent) {
    await page.route(
      `${authOrigin}/authorize?**`,
      (route) => {
        const url = new URL(route.request().url())
        url.searchParams.set('prompt', 'consent')
        return route.continue({ url: url.toString() })
      },
      { times: 1 },
    )
  }
  await page.goto(origin)
  await page.getByRole('button', { name: /(?:Sign|Log) in with MyAuth/ }).click()
  await page.getByLabel('Username', { exact: true }).fill(accounts[account].username)
  await page.getByLabel('Password', { exact: true }).fill(accounts[account].password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await page.waitForURL((url) => url.pathname === '/consent' || url.origin === origin)
  const consentShown = new URL(page.url()).pathname === '/consent'
  if (forceConsent) expect(consentShown, 'prompt=consent must display the consent page').toBe(true)
  if (consentShown) await page.getByRole('button', { name: 'Allow', exact: true }).click()
  await page.waitForURL((url) => url.origin === origin && url.pathname !== '/callback')
  return consentShown
}

test('administrator consent, authenticated API and event stream, then remembered consent', async ({ page }) => {
  const errors = browserErrors(page)
  const apiStatuses: number[] = []
  const eventRequests: { hasBearerHeader: boolean; hasTokenInUrl: boolean }[] = []
  page.on('response', (response) => {
    if (new URL(response.url()).pathname === '/admin/clients') apiStatuses.push(response.status())
  })
  page.on('request', (request) => {
    const url = new URL(request.url())
    if (url.pathname === '/admin/events')
      eventRequests.push({
        hasBearerHeader: /^Bearer .+/.test(request.headers().authorization ?? ''),
        hasTokenInUrl: url.searchParams.has('access_token'),
      })
  })
  await signIn(page, consoleOrigin, 'admin', true)
  await expect(page.getByRole('heading', { name: 'Admin Dashboard', exact: true })).toBeVisible()
  await expect(page.getByText('Demo service client (client_credentials)', { exact: true })).toBeVisible()
  await expect(page.getByText('Live events connected', { exact: true })).toBeVisible()
  expect(apiStatuses).toContain(200)
  expect(eventRequests.length).toBeGreaterThan(0)
  expect(eventRequests.every((request) => request.hasBearerHeader && !request.hasTokenInUrl)).toBe(true)
  await expect(page.getByRole('alert')).toHaveCount(0)

  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Admin sign-in', exact: true })).toBeVisible()
  expect(await signIn(page, consoleOrigin, 'admin')).toBe(false)
  await expect(page.getByRole('heading', { name: 'Admin Dashboard', exact: true })).toBeVisible()
  expect(errors).toEqual([])
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
})

test('demo profile, refresh rotation and public-client logout, then remembered consent', async ({ page }) => {
  const errors = browserErrors(page)
  await signIn(page, demoOrigin, 'demo', true)
  await expect(page.getByText('demo@example.com', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Refresh token', exact: true }).click()
  await expect(
    page
      .getByRole('listitem')
      .filter({ hasText: 'New access_token + new refresh_token. The old refresh_token is now ROTATED.' }),
  ).toBeVisible()
  await expect(page.getByText('demo@example.com', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Log out', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Log in to Acme Notes', exact: true })).toBeVisible()
  await expect(page.getByRole('status')).toContainText('Both tokens were revoked')
  expect(await page.evaluate(() => sessionStorage.getItem('oauth_tokens'))).toBeNull()

  expect(await signIn(page, demoOrigin, 'demo')).toBe(false)
  await expect(page.getByText('demo@example.com', { exact: true })).toBeVisible()
  expect(errors).toEqual([])
  await page.getByRole('button', { name: 'Log out', exact: true }).click()
  await expect(page.getByRole('status')).toContainText('Both tokens were revoked')
})
