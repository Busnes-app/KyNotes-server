import { test, expect, type Page } from '@playwright/test';
import ky from '../src/ky-ui/brand-build.json' with { type: 'json' };
import hosted from '../src/ky-ui/brand-build-krotri.json' with { type: 'json' };
import { ADMIN, OWNER, SETUP_TOKEN, signIn } from './people';

const krotri = process.env.KYNOTES_BROWSER_BRAND === 'krotri';
const brand = krotri ? hosted : ky;
// ky-launch#11, written out so a drift in the vendored profile fails here too. `bg` is the
// default theme's page background (Busnes for Ky, Heather for Krotri), light then dark.
const want = krotri
  ? { title: 'Krotri Notes', line: 'Krotri, built on Ky Technologies.', bg: ['rgb(243, 244, 247)', 'rgb(30, 33, 43)'] }
  : { title: 'KyNotes', line: 'Built on Ky Technologies.', bg: ['rgb(248, 246, 240)', 'rgb(24, 35, 38)'] };

async function checkFooter(page: Page, auth: boolean, zoom = false) {
  const footer = page.locator('.ky-legal-footer');
  const line = footer.locator('.ky-legal-line');
  await expect(line).toBeVisible();
  expect(await line.textContent()).toBe(brand.strings.operatorLine);
  await expect(footer.getByRole('link')).toHaveCount(krotri ? 2 : 0);
  // Krotri shows the code notice under the line on every page.
  if (krotri) await expect(footer.getByRole('note')).toHaveText(`Code not verified: you're trusting ${hosted.suite}'s server for this page.`);
  if (krotri) {
    for (const [label, href] of [['EULA', hosted.legal.eula], ['Privacy Policy', hosted.legal.privacy]]) {
      const link = footer.getByRole('link', { name: label, exact: true });
      await expect(link).toHaveAttribute('href', href);
      await expect(link).toHaveAttribute('target', '_blank');
      await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
      await page.keyboard.press('Tab');
      await link.focus();
      await expect(link).toHaveCSS('outline-style', 'solid');
    }
  }
  if (!auth) {
    // The shell rule: last child of the main column, never under the sidebar.
    await expect(page.locator('.ky-content > .ky-legal-footer:last-child')).toHaveCount(1);
    const [side, foot] = await Promise.all([page.locator('.ky-sidebar').boundingBox(), footer.boundingBox()]);
    if (page.viewportSize()!.width > 720) expect(foot!.x).toBeGreaterThanOrEqual(side!.x + side!.width - 1);
    else expect(foot!.y).toBeGreaterThanOrEqual(side!.y + side!.height - 1);
  }
  await page.evaluate(() => document.fonts.ready);
  const metrics = await line.evaluate(el => {
    const range = document.createRange();
    range.selectNodeContents(el);
    const footer = el.closest('footer')!;
    const ctx = document.createElement('canvas').getContext('2d', { willReadFrequently: true })!;
    const luminance = (color: string) => {
      ctx.clearRect(0, 0, 1, 1); ctx.fillStyle = color; ctx.fillRect(0, 0, 1, 1);
      return [...ctx.getImageData(0, 0, 1, 1).data].slice(0, 3).map(v => v / 255)
        .map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4)
        .reduce((sum, v, i) => sum + v * [.2126, .7152, .0722][i], 0);
    };
    const [ink, bg] = [luminance(getComputedStyle(el).color), luminance(getComputedStyle(footer).backgroundColor)];
    return {
      lines: range.getClientRects().length,
      bottomGap: document.documentElement.scrollHeight - (footer.getBoundingClientRect().bottom + scrollY),
      bottomPadding: parseFloat(getComputedStyle(footer.parentElement!).paddingBottom),
      bottom: footer.getBoundingClientRect().bottom + scrollY,
      clipped: el.scrollWidth > el.clientWidth || el.scrollHeight > el.clientHeight,
      right: el.getBoundingClientRect().right,
      left: el.getBoundingClientRect().left,
      pageOverflow: document.documentElement.scrollWidth > innerWidth,
      overflowing: [...document.querySelectorAll('*')].filter(node => node.getBoundingClientRect().right > innerWidth + 1).map(node => `${node.tagName}.${node.className}: ${Math.round(node.getBoundingClientRect().right)}`),
      contrast: (Math.max(ink, bg) + .05) / (Math.min(ink, bg) + .05),
      size: parseFloat(getComputedStyle(el).fontSize),
    };
  });
  if (!zoom) expect(metrics.lines).toBe(1);
  expect(metrics.clipped).toBe(false);
  expect(metrics.left).toBeGreaterThanOrEqual(0);
  expect(metrics.right).toBeLessThanOrEqual(page.viewportSize()!.width);
  if (auth) expect(metrics.pageOverflow, JSON.stringify(metrics.overflowing)).toBe(false);
  expect(Math.abs(metrics.bottomGap - metrics.bottomPadding)).toBeLessThanOrEqual(1);
  expect(metrics.bottom).toBeGreaterThanOrEqual(page.viewportSize()!.height - metrics.bottomPadding - 1);
  expect(metrics.contrast).toBeGreaterThanOrEqual(4.5);
  if (zoom && krotri) {
    expect(metrics.size).toBeGreaterThanOrEqual(20);
    const phrases = await line.evaluate(el => ['Ky Technologies'].map(name => {
      const start = el.textContent!.indexOf(name);
      const range = document.createRange();
      range.setStart(el.firstChild!, start);
      range.setEnd(el.firstChild!, start + name.length);
      return [...range.getClientRects()].map(rect => ({ left: rect.left, right: rect.right }));
    }));
    for (const rects of phrases) {
      expect(rects).toHaveLength(1);
      expect(rects[0].left).toBeGreaterThanOrEqual(0);
      expect(rects[0].right).toBeLessThanOrEqual(320);
    }
  }
}

async function captures(page: Page, surface: string, auth: boolean, output: (name: string) => string) {
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme });
    for (const width of [1280, 390]) {
      await page.setViewportSize({ width, height: 900 });
      await checkFooter(page, auth);
      await page.screenshot({ path: output(`after-${surface}-${width}-${colorScheme}.png`), fullPage: true });
    }
  }
  await page.setViewportSize({ width: 320, height: 900 });
  await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme });
    await checkFooter(page, auth, true);
  }
  await page.evaluate(() => { document.documentElement.style.fontSize = ''; });
  await page.setViewportSize({ width: 1280, height: 900 });
}

test('selected build legal footer on real first-run, sign-in and Notes pages', async ({ page }, testInfo) => {
  const response = await page.goto('/');
  expect(response!.headers()['content-security-policy']).toContain("script-src 'self'");
  await expect(page).toHaveTitle(brand.products.kynotes.title);
  await expect(page).toHaveTitle(want.title);
  for (const [i, colorScheme] of (['light', 'dark'] as const).entries()) {
    await page.emulateMedia({ colorScheme });
    await expect(page.locator('body')).toHaveCSS('background-color', want.bg[i]);
  }
  expect((await page.locator('.ky-legal-line').textContent())!.replace(/\u00a0/g, ' ')).toBe(want.line);
  await expect(page.getByLabel('Username', { exact: true }).or(page.getByLabel('Setup token'))).toBeVisible();
  if (await page.getByLabel('Setup token').isVisible()) {
    await captures(page, 'setup', true, name => testInfo.outputPath(name));
    await page.getByLabel('Setup token').fill(SETUP_TOKEN);
    await page.getByLabel('Administrator username').fill(ADMIN.username);
    await page.getByLabel('Administrator password', { exact: true }).fill(ADMIN.password);
    await page.getByLabel('Confirm administrator password').fill(ADMIN.password);
    await page.getByLabel('Everyday username').fill(OWNER.username);
    await page.getByLabel('Everyday password', { exact: true }).fill(OWNER.password);
    await page.getByLabel('Confirm everyday password').fill(OWNER.password);
    await page.getByRole('button', { name: `Initialize ${brand.products.kynotes.title}`, exact: true }).click();
    await expect(page.getByRole('navigation', { name: 'Administration sections' })).toBeVisible();
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  }
  await expect(page.getByLabel('Username', { exact: true })).toBeVisible();
  await captures(page, 'signin', true, name => testInfo.outputPath(name));
  await signIn(page, OWNER.username, OWNER.password);
  await captures(page, 'notes', false, name => testInfo.outputPath(name));
  await expect(page).toHaveTitle(want.title); // set by the app once Notes is open
});
