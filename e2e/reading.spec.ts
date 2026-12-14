import { expect, test } from '@playwright/test';

const EXPECTED = [
  'https://doi.org/10.1007/3-540-48405-1_18',
  'https://doi.org/10.1007/11761679_17',
  'https://eprint.iacr.org/2006/387',
  'https://doi.org/10.1007/s00145-020-09366-9',
  'https://doi.org/10.1007/978-3-642-38980-1_14',
] as const;

test('Further reading is initially visible outside main with pinned sources and matching DOI text', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#lecture-reading');
  await expect(section).toBeVisible();
  await expect(page.locator('main #lecture-reading')).toHaveCount(0);
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(section.locator('li')).toHaveCount(5);
  expect(await section.locator('li > a').evaluateAll(
    (links) => links.map((link) => (link as HTMLAnchorElement).href),
  )).toEqual(EXPECTED);
  for (const link of await section.locator('a[href^="https://doi.org/"]').all()) {
    const href = await link.getAttribute('href');
    await expect(link).toHaveText(`doi:${href!.replace('https://doi.org/', '')}`);
  }
});
