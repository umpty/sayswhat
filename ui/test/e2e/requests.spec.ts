import { expect, expectAccessible, expectFits, test } from './site.ts';

const controls = 'button, input, select, textarea, [tabindex="0"]';

test('starts empty, and shows what comes', async ({ page, core }) => {
  await expect(page.getByText('No requests')).toBeVisible();
  await expectAccessible(page);
  await expectFits(page);
  await core.ask('/json?page=1');
  const row = page.getByRole('row', { name: '/json?page=1' });
  await expect(row).toContainText('200');
  await expect(row).toContainText('GET');
  await expect(page.getByText('No requests')).toBeHidden();
  await expect(page.getByRole('contentinfo')).toContainText('1 request');
});

test('Setup stays next to Rules and File when requests are in the list', async ({ page, core }) => {
  await core.ask('/json?page=1');
  await expect(page.getByRole('row', { name: '/json?page=1' })).toBeVisible();
  const bar = page.getByRole('button', { name: 'Setup', exact: true });
  await expect(bar).toBeVisible();
  await expect(page.getByRole('button', { name: 'Rules' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'File' })).toBeVisible();
  await bar.click();
  await expect(page.getByRole('dialog', { name: 'Setup' })).toBeVisible();
});

test('shows the request and the answer in every form', async ({ page, core }) => {
  await core.ask(
    '/json?page=1&name=a+b',
    'POST',
    { cookie: 'theme=dark', 'content-type': 'application/x-www-form-urlencoded' },
    'a=1&b=two+words',
  );
  await page.getByRole('row', { name: '/json' }).click();
  const answer = page.getByRole('region', { name: 'Answer', exact: true });
  await expect(answer.locator('.code-line').first()).toHaveText('{');
  await expect(answer).toContainText('"orders": [');
  await expect(answer).toContainText('2.50');
  await expectAccessible(page);
  await answer.getByRole('button', { name: 'Plain' }).click();
  await expect(answer).toContainText('{"name":"Ann","orders":[1,2.50,true,null]');
  await answer.getByRole('button', { name: 'Bytes' }).click();
  await expect(answer).toContainText('00000000  7b 22 6e 61');
  await answer.getByRole('tab', { name: 'Cookies 1' }).click();
  await expect(answer.getByRole('row', { name: 'sid abc' })).toBeVisible();
  await answer.getByRole('tab', { name: 'Connection' }).click();
  await expect(answer).toContainText('HTTP/1.1');
  await expectAccessible(page);

  const request = page.getByRole('region', { name: 'Request', exact: true });
  await expect(request).toContainText('b: two words');
  await request.getByRole('tab', { name: 'Query 2' }).click();
  await expect(request.getByRole('row', { name: 'name a b' })).toBeVisible();
  await page.keyboard.press('ArrowRight');
  await expect(request.getByRole('tab', { name: 'Cookies 1' })).toBeFocused();
  await expectFits(page);
});

test('an image is shown as an image', async ({ page, core }) => {
  await core.ask('/image');
  await page.getByRole('row', { name: '/image' }).click();
  const image = page.getByRole('img', { name: 'Image in the answer' });
  await expect(image).toBeVisible();
  await expect
    .poll(() => image.evaluate((element: HTMLImageElement) => element.naturalWidth))
    .toBe(1);
});

test('what a server sends stays text', async ({ page, core }) => {
  await core.ask('/hostile?<img src=x onerror=alert(1)>'.replaceAll(' ', '%20'));
  await page.getByRole('row', { name: '/hostile' }).click();
  const answer = page.getByRole('region', { name: 'Answer', exact: true });
  await expect(answer).toContainText("<script>document.title='taken'</script>");
  await expect(answer).toContainText('\\u{202e}hidden\\u{1b}[2J');
  await answer.getByRole('tab', { name: 'Headers' }).click();
  await expect(answer).toContainText('<img src=x onerror=alert(1)>');
  await answer.getByRole('tab', { name: 'Cookies' }).click();
  await expect(answer).toContainText('<script>alert(1)</script>');
  await expect(page).toHaveTitle('sayswhat');
  expect(await page.locator('script').count()).toBe(1);
  expect(await page.locator('img:not(.image)').count()).toBe(0);
});

test('a script that got into the page anyway does nothing', async ({ context, core }) => {
  // The page of the other tests refuses the errors that this one is about.
  const page = await context.newPage();
  await page.goto(core.page);
  const reached = await page.evaluate(async (origin) => {
    const script = document.createElement('script');
    try {
      script.textContent = "document.title = 'taken'";
    } catch {
      // Some browsers refuse here already.
    }
    document.body.append(script);
    const image = new Image();
    const seen = new Promise((done) => {
      image.addEventListener('load', () => done(true));
      image.addEventListener('error', () => done(false));
    });
    image.src = `${origin}/image`;
    const sent = fetch(`${origin}/echo`, { mode: 'no-cors' }).then(
      () => true,
      () => false,
    );
    return [await seen, await sent];
  }, core.origin);
  expect(reached).toEqual([false, false]);
  await expect(page).toHaveTitle('sayswhat');
});

test('scrolls through a long body, and finds a line', async ({ page, core }) => {
  await core.ask('/large');
  await page.getByRole('row', { name: '/large' }).click();
  const body = page.getByRole('group', { name: 'Body of the answer' });
  await expect(body).toContainText('line 0 of many');
  expect(await body.locator('.code-line').count()).toBeLessThan(300);
  const find = page.getByRole('searchbox', { name: 'Find in the answer' });
  await find.fill('line 199999 of');
  await find.press('Enter');
  await expect(body).toContainText('line 199999 of many');
  await find.fill('not there');
  await find.press('Enter');
  await expect(find).toHaveAttribute('aria-invalid', 'true');
});

test('follows steady traffic without drawing all the time', async ({ page, core }) => {
  let asked = 0;
  page.on('request', (request) => {
    asked += request.url().endsWith('/call/list') ? 1 : 0;
  });
  await core.ask('/first');
  await expect(page.getByRole('row', { name: '/first' })).toBeVisible();
  asked = 0;
  const end = Date.now() + 4000;
  let sent = 0;
  while (Date.now() < end) {
    sent += 5;
    await Promise.all(Array.from({ length: 5 }, () => core.ask('/again')));
  }
  expect(sent).toBeGreaterThan(100);
  expect(asked).toBeLessThan(25);
  await core.ask('/last');
  await expect(page.getByRole('row', { name: '/last' })).toBeInViewport();
});

test('searches, sorts and clears', async ({ page, core }) => {
  for (const path of ['/json', '/missing', '/broken', '/other']) {
    await core.ask(path);
  }
  const grid = page.getByRole('grid', { name: 'Requests' });
  const rows = grid.locator('.rows > .row');
  await expect(rows).toHaveCount(4);
  await page.getByRole('button', { name: 'Errors' }).click();
  await expect(rows).toHaveCount(2);
  const search = page.getByRole('searchbox', { name: 'Search' });
  await expect(search).toHaveValue('is:error');
  await search.fill('body:"not found"');
  await expect(rows).toHaveCount(1);
  await expect(page.getByRole('contentinfo')).toContainText('1 of 4 requests');
  await search.fill('status:abc');
  await expect(page.getByRole('alert')).toContainText('abc is not a status');
  await expect(rows).toHaveCount(1);
  await search.press('Escape');
  await expect(rows).toHaveCount(4);
  await grid.getByRole('button', { name: 'Status' }).click();
  await grid.getByRole('button', { name: 'Status' }).click();
  await expect(rows.first()).toContainText('/broken');
  await expect(grid.getByRole('columnheader', { name: 'Status' })).toHaveAttribute(
    'aria-sort',
    'descending',
  );
  await page.getByRole('button', { name: 'Clear' }).click();
  await expect(page.getByText('No requests')).toBeVisible();
});

test('works with the keyboard alone', async ({ page, core }) => {
  for (let number = 0; number < 80; number += 1) {
    await core.ask(`/number/${number}`);
  }
  const grid = page.getByRole('grid', { name: 'Requests' });
  await expect(page.getByRole('contentinfo')).toContainText('80 requests');
  await grid.focus();
  await page.keyboard.press('Home');
  await expect(page.locator('.row.chosen')).toContainText('/number/0');
  await page.keyboard.press('ArrowDown');
  await expect(page.locator('.row.chosen')).toContainText('/number/1');
  await page.keyboard.press('End');
  await expect(page.locator('.row.chosen')).toContainText('/number/79');
  await expect(page.locator('.row.chosen')).toBeInViewport();
  await page.keyboard.press('Shift+F10');
  await expect(page.getByRole('menuitem').first()).toBeFocused();
  await expectAccessible(page);
  await page.keyboard.press('Escape');
  await expect(grid).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('region', { name: 'Request and answer' })).toBeHidden();
  for (const control of await page.locator(controls).filter({ visible: true }).all()) {
    await control.focus();
    await page.keyboard.press('Shift');
    await expect(control).not.toHaveCSS('outline-style', 'none');
  }
});

test('shows the messages of a WebSocket', async ({ page, core }) => {
  const end = await core.socket();
  await page.getByRole('row', { name: '/socket' }).click();
  const answer = page.getByRole('region', { name: 'Answer', exact: true });
  await expect(answer.getByRole('tab', { name: 'Messages 2' })).toBeVisible();
  await answer.getByRole('button', { name: 'hello' }).click();
  await answer.getByRole('button', { name: '{"a":[1,2]}' }).click();
  await expect(answer.getByRole('group', { name: 'Body of the message' })).toContainText('"a": [');
  await expectAccessible(page);
  end();
});

test('has room on a phone', async ({ page, core }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await core.ask('/json');
  await page.getByRole('row', { name: '/json' }).click();
  await expect(page.getByRole('grid')).toBeHidden();
  await page.getByRole('button', { name: 'Back' }).click();
  await expect(page.getByRole('grid')).toBeVisible();
});
