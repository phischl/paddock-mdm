import { expect, test } from '@playwright/test'
import { login, stepUp } from './auth'
import { expectAccessible, watchCSP } from './checks'

const root = ['platform-admin@paddock.test', 'dev_platform_admin_password', 'dev_platform_admin_totp_key'] as const

// Plan M17 / PDK-1018: the platform administrator requests the deletion of a fresh organization, sees it pending
// with its date and cancels it again, so the run leaves an ordinary active organization behind.
test('platform admin requests the deletion of an organization, sees it pending and cancels it', async ({ page }) => {
  // Harness budget: creating the organization takes up to 65 s and the dated chip is awaited up to 120 s below.
  test.setTimeout(300_000)
  const csp = watchCSP(page)
  const slug = `e2e-${Date.now().toString(36)}`
  await login(page, root[0], root[1])
  await expect(page).toHaveURL(/\/platform\/organizations$/)

  await page.getByTestId('create-organization').click()
  const create = page.getByRole('dialog', { name: 'New organization' })
  await create.getByLabel('Slug').fill(slug)
  await create.getByLabel('Name').fill(`E2E ${slug}`)
  await create.getByRole('button', { name: 'Create' }).click()
  await expect(create).toBeHidden({ timeout: 65_000 })

  await page.getByTestId('list-search').getByRole('searchbox').fill(slug)
  await expect(page.getByTestId(`org-delete-${slug}`)).toBeVisible()

  await page.getByTestId(`org-delete-${slug}`).click()
  const dialog = page.getByTestId('confirm-dialog')
  await expect(dialog.getByTestId('confirm-accept')).toBeDisabled()
  await dialog.getByTestId('confirm-reason').getByRole('textbox').fill('contract ended')
  await dialog.getByTestId('confirm-typed').getByRole('textbox').fill(slug)
  await expectAccessible(page)
  // The step-up replays the request, so only the accepted one (202) counts.
  const requested = page.waitForResponse(
    (r) => r.request().method() === 'POST' && /\/organizations\/[^/]+\/delete$/.test(r.url()) && r.status() === 202,
  )
  await stepUp(page, () => dialog.getByTestId('confirm-accept').click(), ...root)
  // The API answers before the worker issues the uninstalls, so this proves the issuing phase deterministically.
  const body = (await (await requested).json()) as { deletion?: { uninstalls_issued_at: string | null } }
  expect(body.deletion).toBeDefined()
  expect(body.deletion?.uninstalls_issued_at).toBeNull()

  await page.getByTestId('list-search').getByRole('searchbox').fill(slug)
  // The worker may already have finished its round by now; the API response above proved the issuing phase.
  const issuing = page.getByTestId(`org-deletion-issuing-${slug}`)
  const pending = page.getByTestId(`org-deletion-pending-${slug}`)
  await expect(issuing.or(pending)).toBeVisible()
  if (await issuing.isVisible()) await expect(issuing).toContainText('uninstalling devices')
  // The offboarding worker runs once a minute (OffboardingInterval) and the dated chip needs the round that issues
  // the uninstalls, which may only start after the one already running; two rounds bound it to 2 x 60 s = 120 000 ms.
  // The list does not poll, so every attempt reloads it; the search stays in the URL query.
  await expect(async () => {
    await page.reload()
    await expect(pending).toContainText('Deletion on', { timeout: 2_000 })
  }).toPass({ timeout: 120_000, intervals: [2_000] })
  await expect(page.getByTestId(`org-delete-${slug}`)).toBeHidden()

  await page.getByTestId(`org-cancel-deletion-${slug}`).click()
  await page.getByTestId('confirm-dialog').getByTestId('confirm-accept').click()
  await expect(page.getByTestId(`org-deletion-pending-${slug}`)).toBeHidden()
  await expect(page.getByTestId(`org-delete-${slug}`)).toBeVisible()
  expect(csp).toEqual([])
})
