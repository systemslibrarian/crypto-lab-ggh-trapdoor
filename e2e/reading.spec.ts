import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

const EXPECTED = [
  'https://doi.org/10.1007/bfb0052231',
  'https://doi.org/10.1007/bf01457454',
  'https://doi.org/10.1007/3-540-48405-1_18',
  'https://doi.org/10.1007/11761679_17',
  'https://eprint.iacr.org/2006/387',
  'https://doi.org/10.1145/1374376.1374407',
  'https://doi.org/10.1007/s00145-020-09366-9',
  'https://doi.org/10.1007/978-3-642-38980-1_14',
] as const;

test('Further reading is initially visible outside main with pinned sources and matching DOI text', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(section.locator('li')).toHaveCount(8);
  expect(await section.locator('li > a').evaluateAll(
    (links) => links.map((link) => (link as HTMLAnchorElement).href),
  )).toEqual(EXPECTED);
  for (const link of await section.locator('a[href^="https://doi.org/"]').all()) {
    const href = await link.getAttribute('href');
    await expect(link).toHaveText(`doi:${href!.replace('https://doi.org/', '')}`);
  }

  // The section's old address still lands on it, clear of the sticky top bar: first as a
  // link followed on the open page, then as a fresh visit.
  for (const start of ['.', 'about:blank']) {
    await page.goto(start);
    await page.goto('./#lecture-reading');
    await expect(page).toHaveURL(/#further-reading$/);
    await expect(section.getByRole('heading', { name: 'Further reading' })).toBeInViewport();
    const gap = await page.evaluate(() =>
      document.querySelector('#further-reading')!.getBoundingClientRect().top
        - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);
    expect(gap).toBeGreaterThanOrEqual(0);
  }
});


test('Act 5 explains the ML-KEM coefficient support and the GGH residue boundary', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const comparison = page.locator('#act-5');
  await expect(comparison.getByRole('link', { name: 'Lee and Hahn (2010)' })).toHaveAttribute(
    'href', 'https://doi.org/10.1007/s11786-009-0018-5',
  );
  await expect(comparison).toContainText('a complete solution to the dimension-400 challenge in a separate follow-up paper');
  await expect(comparison).toContainText('k = 4·⌈√n⌉');
  await expect(comparison).toContainText('Both 0 and 1 are possible outputs');
  await expect(comparison).toContainText('no fixed residue shared by all possible outputs modulo any integer greater than 1');
  await expect(comparison).toContainText('A single finite sample cannot establish that property');
  await expect(comparison.getByRole('link', { name: 'FIPS 203 Algorithm 8' })).toHaveAttribute(
    'href', 'https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=32',
  );
  const axe = await new AxeBuilder({ page }).include('#act-5')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});
