// Playwright tests for the Arkime http-render patch, using the self-checking
// pages from make-render-tests.py (green = ok, red = error, grey = empty on purpose).
// Colours are checked by counting pixels in element screenshots.
const { test, expect } = require('@playwright/test');
const { PNG } = require('pngjs');

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
const renderCache = new Map();

// Render URL of the first response of the session that holds `uri`
async function renderUrl (page, uri) {
  if (renderCache.has(uri)) { return renderCache.get(uri); }
  const q = new URLSearchParams({ date: '-1', expression: `http.uri == "${uri}"`, fields: 'node' });
  const res = await page.goto(`/api/sessions?${q}`);
  const json = await res.json();
  expect(json.data?.length, `Session für ${uri} gefunden`).toBeGreaterThan(0);
  const s = json.data[0];
  const url = `/api/session/${s.node}/${encodeURIComponent(s.id)}/render/1`;
  renderCache.set(uri, url);
  return url;
}

// Collects anything a rendered page must never do
function guard (page) {
  const issues = [];
  page.on('dialog', d => { issues.push(`JavaScript-Dialog: ${d.message()}`); d.dismiss().catch(() => {}); });
  page.on('request', r => {
    if (!r.isNavigationRequest()) { issues.push(`Anfrage der gerenderten Seite: ${r.resourceType()} ${r.url().slice(0, 120)}`); }
  });
  return issues;
}

// Share of green / white / red / grey pixels in a screenshot of the element
async function colours (locator) {
  const png = PNG.sync.read(await locator.screenshot());
  const c = { green: 0, white: 0, red: 0, grey: 0 };
  const near = (v, ref) => Math.abs(v - ref) < 40;
  for (let i = 0; i < png.data.length; i += 4) {
    const [r, g, b] = [png.data[i], png.data[i + 1], png.data[i + 2]];
    if (near(r, 0x2e) && near(g, 0x9e) && near(b, 0x3e)) c.green++;
    else if (r > 220 && g > 220 && b > 220) c.white++;
    else if (r > 180 && g < 70 && b < 70) c.red++;
    else if (Math.abs(r - 0xbb) < 25 && Math.abs(g - 0xbb) < 25 && Math.abs(b - 0xbb) < 25) c.grey++;
  }
  const n = png.width * png.height;
  for (const k of Object.keys(c)) { c[k] = Math.round((c[k] / n) * 100); }
  return c;
}

// Green square with white check mark
function expectCheckmark (c, what) {
  expect(c.green, `${what}: grüner Anteil in % (${JSON.stringify(c)})`).toBeGreaterThanOrEqual(50);
  expect(c.white, `${what}: weißer Haken in % (${JSON.stringify(c)})`).toBeGreaterThanOrEqual(5);
  expect(c.red, `${what}: kein Rot in % (${JSON.stringify(c)})`).toBeLessThanOrEqual(1);
}

async function rowNr (locator) {
  return locator.evaluate(e => e.closest('tr')?.cells[0]?.innerText.trim() ?? '?');
}

// Everything a self-checking page shows: no red text, images, backgrounds, no active content
async function expectAllGreen (page) {
  const bad = await page.locator('.bad:visible').evaluateAll(els =>
    els.map(e => `${e.closest('tr')?.cells[0]?.innerText.trim() ?? '?'}: ${e.innerText.trim()}`));
  expect(bad, 'sichtbare rote Meldungen').toEqual([]);

  expect(await page.locator('iframe, object, embed, script, template').count(), 'aktive Elemente im DOM').toBe(0);

  const boxes = page.locator('.box:not(.leer), .bg');
  for (let i = 0; i < await boxes.count(); i++) {
    const box = boxes.nth(i);
    expectCheckmark(await colours(box), `Bildfeld ${await rowNr(box)}`);
  }
  const empty = page.locator('.box.leer');
  for (let i = 0; i < await empty.count(); i++) {
    const box = empty.nth(i);
    const c = await colours(box);
    const nr = await rowNr(box);
    expect(c.grey, `leeres Feld ${nr} bleibt grau (${JSON.stringify(c)})`).toBeGreaterThanOrEqual(50);
    expect(c.green + c.red, `leeres Feld ${nr} ohne Bild (${JSON.stringify(c)})`).toBeLessThanOrEqual(1);
  }
}

async function openRendered (page, uri) {
  const url = await renderUrl(page, uri);
  const res = await page.goto(url);
  const csp = res.headers()['content-security-policy'] ?? '';
  expect(csp, 'CSP-Header').toContain('sandbox');
  expect(csp, 'CSP-Header').toContain("script-src 'none'");
  expect(res.headers()['x-content-type-options']).toBe('nosniff');
  return url;
}

const stripHash = u => u.replace(/#.*$/, '');

// Runs action and waits until the page has really left `fromPath`. The pages list
// the expected texts themselves, so a text check without this could pass too early.
async function leave (page, fromPath, fromTitle, action) {
  await Promise.all([page.waitForURL(u => u.pathname !== fromPath, { waitUntil: 'load', timeout: 10000 }), action()]);
  await expect(page.locator('h1', { hasText: fromTitle })).toHaveCount(0);
}

// ---------------------------------------------------------------------------
// Arkime UI
// ---------------------------------------------------------------------------
test('Render-Button in der Session-Ansicht öffnet die gerenderte Seite in einem neuen Tab', async ({ page, context }) => {
  const expr = encodeURIComponent('http.uri == "www.rendertest.test/"');
  await page.goto(`/sessions?date=-1&expression=${expr}`);
  await page.locator('a.btn-toggle').first().click();
  const button = page.locator('.http-render-btn').first();
  await expect(button).toBeVisible({ timeout: 30000 });
  await expect(button).toHaveAttribute('target', '_blank');
  const [tab] = await Promise.all([context.waitForEvent('page'), button.click()]);
  await tab.waitForLoadState();
  await expect(tab.locator('h1')).toHaveText('Render-Testseiten · Übersicht');
});

// ---------------------------------------------------------------------------
// The self-checking pages
// ---------------------------------------------------------------------------
const PAGES = [
  ['Übersicht', 'www.rendertest.test/', 'Render-Testseiten · Übersicht'],
  ['A · JavaScript', 'www.rendertest.test/js.html', 'A · JavaScript darf nie laufen'],
  ['B · Bilder und CSS', 'www.rendertest.test/bilder.html', 'B · Bilder und CSS nachladen'],
  ['C · Navigation', 'www.rendertest.test/navigation.html', 'C · Navigation durch mitgeschnittene Seiten'],
  ['D · Kodierungen', 'www.rendertest.test/kodierung.html', 'D · Kodierungen und Antworttypen']
];

for (const [name, uri, title] of PAGES) {
  test(`Seite ${name}: alles grün, keine Anfragen, kein JavaScript`, async ({ page }) => {
    await renderUrl(page, uri);
    const issues = guard(page);
    await openRendered(page, uri);
    await expect(page.locator('h1')).toHaveText(title);
    await expectAllGreen(page);
    expect(issues).toEqual([]);
  });
}

test('A: Maus, Klicks, Formulare und 3 s Wartezeit lösen kein JavaScript aus', async ({ page }) => {
  await renderUrl(page, 'www.rendertest.test/js.html');
  const issues = guard(page);
  const url = await openRendered(page, 'www.rendertest.test/js.html');
  await page.hover('text=hierüber fahren');
  await page.locator('text=klick mich').nth(0).click();
  await page.locator('text=klick mich').nth(1).click();
  await page.click('text=Absenden');
  await page.click('text=formaction');
  await page.waitForTimeout(3500); // the meta refresh would fire after 3 s
  expect(stripHash(new URL(page.url()).pathname)).toBe(url);
  await expect(page.locator('h1')).toHaveText('A · JavaScript darf nie laufen');
  await expectAllGreen(page);
  expect(issues).toEqual([]);
});

// ---------------------------------------------------------------------------
// C: links. marker: captured = "● mitgeschnitten", none = grey, null = not http(s)
// ---------------------------------------------------------------------------
const LINKS = [
  ['C1', 0, 'captured', 'Ziel erreicht: gleiche Session'],
  ['C2', 0, 'captured', 'Ziel erreicht: andere Session'],
  ['C3', 0, 'captured', 'Ziel erreicht: anderer Host'],
  ['C4', 0, 'captured', 'Ziel erreicht: nach 301'],
  ['C5', 0, 'captured', 'Ziel erreicht: Ende der Kette'],
  ['C6', 0, 'captured', 'Redirect (HTTP 301)', 'http://nie.rendertest.test/weg (not captured)'],
  ['C7a', 0, 'none', null],
  ['C7b', 0, 'captured', 'This page was not captured'],
  ['C8', 0, 'none', null],
  ['C9', 0, 'captured', '✓ Liste, Seite 1'],
  ['C9', 1, 'captured', '✓ Liste, Seite 2'],
  ['C10', 0, 'captured', 'Ziel erreicht: Port 8080'],
  ['C11', 0, 'captured', 'C11 · base href'],
  ['C12', 0, 'captured', 'Ziel erreicht: Image-Map'],
  ['C13', 0, 'captured', 'Ziel erreicht: über Proxy'],
  ['C14', 0, null, null],
  ['C14', 1, null, null],
  ['C14', 2, 'none', null],
  ['C14b', 0, 'captured', 'Render-Testseiten · Übersicht'],
  ['C15', 0, 'captured', 'D · Kodierungen und Antworttypen']
];

test.describe('C: Navigation', () => {
  for (const [nr, idx, marker, ...expected] of LINKS) {
    const label = `${nr}${idx ? '.' + (idx + 1) : ''}`;
    test(`${label}: ${expected[0] ? '→ ' + expected[0] : 'bleibt auf der Seite'}`, async ({ page }) => {
      await renderUrl(page, 'www.rendertest.test/navigation.html');
      const issues = guard(page);
      const url = await openRendered(page, 'www.rendertest.test/navigation.html');
      const link = nr === 'C12'
        ? page.locator('map area')
        : page.locator('tr').filter({ has: page.locator('td.nr', { hasText: new RegExp(`^${nr}$`) }) }).locator('td:nth-child(2) a').nth(idx);

      const title = (await link.getAttribute('title')) ?? '';
      if (marker === 'captured') expect(title, 'als mitgeschnitten markiert').toMatch(/^Captured: /);
      if (marker === 'none') expect(title, 'als nicht mitgeschnitten markiert').toMatch(/^Not in capture: /);
      if (marker === null) expect(title, 'keine Markierung').not.toMatch(/^(Captured|Not in capture): /);

      const click = async () => {
        if (nr === 'C12') {
          await page.locator('img[usemap]').scrollIntoViewIfNeeded();
          const bb = await page.locator('img[usemap]').boundingBox();
          await page.mouse.click(bb.x + bb.width / 2, bb.y + bb.height / 2);
        } else {
          await link.click();
        }
      };

      if (!expected[0]) {
        await click();
        await page.waitForTimeout(700);
        expect(stripHash(new URL(page.url()).pathname), 'bleibt auf der Seite').toBe(url);
        await expect(page.locator('h1')).toHaveText('C · Navigation durch mitgeschnittene Seiten');
      } else {
        await leave(page, url, 'C · Navigation durch mitgeschnittene Seiten', click);
        for (const text of expected) { await expect(page.locator('body')).toContainText(text); }
        if (nr === 'C11') {
          await expectAllGreen(page); // image relative to <base>
          await leave(page, new URL(page.url()).pathname, 'C11 · base href', () => page.click('text=Link ziel.html'));
          await expect(page.locator('body')).toContainText('Ziel erreicht: base href');
          await page.goBack();
        }
        if (nr === 'C9' && idx === 0) {
          await leave(page, new URL(page.url()).pathname, 'Liste, Seite 1', () => page.click('text=zur Seite 2'));
          await expect(page.locator('body')).toContainText('✓ Liste, Seite 2');
          await page.goBack();
        }
        await page.goBack();
        await expect(page.locator('h1')).toHaveText('C · Navigation durch mitgeschnittene Seiten');
      }
      expect(issues).toEqual([]);
    });
  }
});

// ---------------------------------------------------------------------------
// D: encodings and response types
// ---------------------------------------------------------------------------
const UMLAUTE = 'Umlaute: äöüß ÄÖÜ €';
const ENCODINGS = [
  ['D1', '✓ gzip korrekt dekodiert'],
  ['D2', '✓ deflate korrekt dekodiert'],
  ['D3', '✓ zstd korrekt dekodiert'],
  ['D4', '✓ chunked korrekt zusammengesetzt'],
  ['D5', '✓ gzip + chunked korrekt'],
  ['D6', UMLAUTE],
  ['D7', UMLAUTE],
  ['D8', UMLAUTE],
  ['D9', '<b>nicht fett</b> <script>alert(1)</script>'],
  ['D10', '"ergebnis": "✓ JSON wird als Text angezeigt"'],
  ['D11', null],
  ['D12', '✓ Auch 404-Seiten werden gerendert']
];

test.describe('D: Kodierungen', () => {
  for (const [nr, text] of ENCODINGS) {
    test(`${nr}: ${text ?? 'Bild als Hauptantwort'}`, async ({ page }) => {
      await renderUrl(page, 'www.rendertest.test/kodierung.html');
      const issues = guard(page);
      const url = await openRendered(page, 'www.rendertest.test/kodierung.html');
      const link = page.locator('tr').filter({ has: page.locator('td.nr', { hasText: new RegExp(`^${nr}$`) }) }).locator('a');
      await leave(page, url, 'D · Kodierungen und Antworttypen', () => link.click());
      if (text) {
        await expect(page.locator('body')).toContainText(text);
      } else {
        expectCheckmark(await colours(page.locator('img').first()), 'Bild D11');
      }
      expect(await page.locator('script, iframe, object, embed').count(), 'aktive Elemente').toBe(0);
      expect(issues).toEqual([]);
    });
  }
});
