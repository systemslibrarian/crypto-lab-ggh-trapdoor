import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [390, 1280]) {
  test(`the skip link reaches the lattice lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 850 });
    await page.goto('./');
    await page.keyboard.press('Tab');
    await expect(page.getByRole('link', { name: 'Skip to content', exact: true })).toBeFocused();
    await page.keyboard.press('Enter');
    const lesson = page.getByRole('main');
    await expect(lesson).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(lesson.getByText('How that becomes encryption', { exact: true })).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(lesson.getByRole('slider', { name: /Dimension/ })).toBeFocused();
  });
}

test('the HNF explanation states its integer-lattice scope', async ({ page }) => {
  await page.goto('./#act-1');
  const firstAct = page.getByRole('region', { name: 'Act 1 Two bases, one lattice' });
  await expect(firstAct.getByText('A full-rank integer lattice has one Hermite-normal-form basis', { exact: false })).toBeVisible();
  await expect(firstAct.getByText('in the same coordinates and under the same normal-form convention', { exact: false })).toBeVisible();
  const scan = await new AxeBuilder({ page }).include('.intro').include('.controls')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
