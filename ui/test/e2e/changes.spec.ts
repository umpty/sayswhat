import type { Page } from '@playwright/test';
import { type Core, expect, expectAccessible, expectFits, test } from './site.ts';

async function addRule(page: Page, core: Core, what: string, fill: () => Promise<void>) {
  await page.getByRole('button', { name: 'Rules' }).click();
  const dialog = page.getByRole('dialog', { name: 'Rules' });
  await dialog.getByRole('button', { name: 'New rule' }).click();
  await dialog.getByLabel('Name').fill(what);
  await dialog.getByLabel('Address').fill(`${core.origin}/*`);
  await dialog.getByLabel('Do').selectOption({ label: what });
  await fill();
  await dialog.getByRole('button', { name: 'Keep' }).click();
  await expect(dialog.getByRole('checkbox', { name: what })).toBeChecked();
  await expectAccessible(page);
  await expectFits(page);
  await dialog.getByRole('button', { name: 'Close', exact: true }).click();
}

test('a rule answers, is switched off, removed and put back', async ({ page, core }) => {
  const dialog = page.getByRole('dialog', { name: 'Rules' });
  await addRule(page, core, 'Answer itself', async () => {
    await dialog.getByLabel('Status').fill('201');
    await dialog.getByLabel('Headers').fill('X-Made: by a rule');
    await dialog.getByLabel('Body').fill('{"made":true}');
  });
  expect(await core.ask('/json')).toBe('{"made":true}');
  const row = page.getByRole('row', { name: 'Changed /json' });
  await expect(row).toContainText('201');
  await page.getByRole('button', { name: 'Rules 1' }).click();
  await dialog.getByRole('checkbox', { name: 'Answer itself' }).uncheck();
  await expect.poll(() => core.ask('/other')).toBe('GET');
  await dialog.getByRole('button', { name: 'Edit' }).click();
  await dialog.getByRole('button', { name: 'Remove' }).click();
  await expect(dialog.getByText('No rules')).toBeVisible();
  await dialog.getByRole('button', { name: 'Put back Answer itself' }).click();
  await expect(dialog.getByRole('checkbox', { name: 'Answer itself' })).not.toBeChecked();
});

test('a rule that cannot work says why', async ({ page }) => {
  await page.getByRole('button', { name: 'Rules' }).click();
  const dialog = page.getByRole('dialog', { name: 'Rules' });
  await dialog.getByRole('button', { name: 'New rule' }).click();
  await dialog.getByRole('button', { name: 'Keep' }).click();
  await expect(dialog.getByRole('alert')).toContainText('it has no name');
});

test('a held request is changed by hand', async ({ page, core }) => {
  await addRule(page, core, 'Hold', async () => {});
  const asked = core.ask('/echo', 'POST', { 'content-type': 'application/json' }, '{"old":1}');
  const row = page.getByRole('row', { name: '/echo' });
  await expect(row).toContainText('Held');
  await expect(page.getByRole('button', { name: 'Held 1' })).toBeVisible();
  await row.click();
  await expect(page.getByText('The request is held')).toBeVisible();
  await expectAccessible(page);
  await page.getByRole('button', { name: 'Change', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Change the request' });
  await dialog.getByLabel('Body').fill('{"new":2}');
  await expectAccessible(page);
  await dialog.getByRole('button', { name: 'Let go' }).click();
  expect(await asked).toBe('{"new":2}');
  await expect(page.getByRole('row', { name: 'Changed /echo' })).toContainText('200');
});

test('a held request is dropped', async ({ page, core }) => {
  await addRule(page, core, 'Hold', async () => {});
  const asked = core.ask('/echo').then(
    () => 'answered',
    () => 'dropped',
  );
  await page.getByRole('row', { name: '/echo' }).click();
  await page.getByRole('button', { name: 'Drop' }).click();
  expect(await asked).toBe('dropped');
  await expect(page.getByRole('row', { name: '/echo' })).toContainText('Failed');
});

test('an action is for the request that was chosen last', async ({ page, core }) => {
  await core.ask('/first', 'POST');
  await core.ask('/second', 'POST');
  await page.getByRole('row', { name: '/first' }).click();
  await expect(page.getByLabel('Address')).toContainText('/first');
  await page.route('**/call/exchange', async (route) => {
    await new Promise((done) => {
      setTimeout(done, 300);
    });
    await route.continue();
  });
  await page.getByRole('row', { name: '/second' }).click();
  await page.getByRole('button', { name: 'Send again' }).click();
  await expect(page.getByRole('row', { name: '/second' })).toHaveCount(2);
  await expect(page.getByRole('row', { name: '/first' })).toHaveCount(1);
});

test('a request is sent again, and changed', async ({ page, core }) => {
  await core.ask('/echo', 'POST', { 'content-type': 'text/plain' }, 'first');
  await page.getByRole('row', { name: '/echo' }).click();
  await page.getByRole('button', { name: 'Send again' }).click();
  const rows = page.locator('.rows > .row');
  await expect(rows).toHaveCount(2);
  await page.getByRole('button', { name: 'Change and send' }).click();
  const dialog = page.getByRole('dialog', { name: 'Change the request' });
  await dialog.getByLabel('Headers').fill('no header');
  await dialog.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(dialog.getByRole('alert')).toHaveText('Not a header: no header');
  await dialog.getByLabel('Headers').fill('X-New: 1');
  await dialog.getByLabel('Address').fill(`${core.origin}/echo?again`);
  await dialog.getByLabel('Body').fill('second');
  await dialog.getByRole('button', { name: 'Send', exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole('row', { name: '/echo?again' })).toContainText('200');
  const answer = page.getByRole('region', { name: 'Answer', exact: true });
  await expect(answer).toContainText('second');
});

test('copies a command and saves a file, without the secrets', async ({
  page,
  core,
  browserName,
}) => {
  test.skip(browserName !== 'chromium', 'only Chromium lets a test read the clipboard');
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  await core.ask('/json?token=abc123', 'GET', { authorization: 'Bearer abcdefgh1' });
  const row = page.getByRole('row', { name: '/json' });
  const pick = async (name: string) => {
    await row.click({ button: 'right' });
    await page.getByRole('menuitem', { name }).click();
  };
  const read = () => page.evaluate(() => navigator.clipboard.readText());
  await pick('Copy as curl, secrets hidden');
  await expect(page.getByRole('status').filter({ hasText: 'Copied, 2 hidden' })).toBeVisible();
  expect(await read()).not.toContain('abc');
  await pick('Copy as curl, with secrets');
  await expect.poll(read).toContain('abcdefgh1');
  await page.getByRole('button', { name: 'File' }).click();
  await page.getByRole('menuitem', { name: 'Save HAR, secrets hidden' }).click();
  await expect(page.getByText('1 saved, ')).toBeVisible();
  await page.getByRole('button', { name: 'File' }).click();
  await page.getByRole('menuitem', { name: 'Open HAR' }).click();
  await expect(page.getByText('1 opened')).toBeVisible();
  await expect(page.getByRole('row', { name: 'token=[hidden 1]' })).toBeVisible();
});

test('the setup names the proxy and the certificate', async ({ page }) => {
  await page.getByRole('button', { name: 'Setup', exact: true }).click();
  const dialog = page.getByRole('dialog', { name: 'Setup' });
  await expect(dialog).toContainText('127.0.0.1:');
  await expect(dialog).toContainText('Every host');
  await dialog.getByLabel('Never look into').fill('*.bank.test');
  await dialog.getByLabel('Never look into').blur();
  await dialog.getByLabel('Only for these hosts').fill('example.test');
  await dialog.getByRole('button', { name: 'New certificate' }).click();
  await expect(dialog.getByRole('region', { name: 'Certificate' })).toContainText(
    'Valid forexample.test',
  );
  await expectAccessible(page);
  await expectFits(page);
  await dialog.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(dialog).toBeHidden();
  await page.getByRole('button', { name: 'Setup', exact: true }).click();
  await expect(dialog.getByLabel('Never look into')).toHaveValue('*.bank.test');
});
