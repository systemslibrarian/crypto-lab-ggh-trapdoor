import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('keyboard exhibit jumps focus the ordinary lesson and retain fragment navigation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const nav = page.getByRole('navigation', { name: 'Exhibits' });
  const link = nav.getByRole('link', { name: 'Encrypt, then decrypt twice' });
  await link.press('Enter');
  await expect(page).toHaveURL(/#act-2$/);
  const lesson = page.getByRole('region', { name: 'Act 2 Encrypt, then decrypt twice' });
  await expect(lesson).toBeFocused({ timeout: 2000 });
  await expect(link).toHaveAttribute('aria-current', 'true');
  await expect(lesson.getByRole('heading', { level: 2 })).toBeInViewport();
  await page.keyboard.press('Tab');
  await expect(lesson.getByRole('combobox', { name: 'Error vector e' })).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#act-2').include('.exhibit-strip')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.goBack();
  await expect(page).not.toHaveURL(/#act-2$/);
  for (const { name, fragment } of [
    { name: 'Two bases, one lattice', fragment: 'act-1' },
    { name: 'Why modern schemes look different', fragment: 'act-5' },
  ]) {
    await nav.getByRole('link', { name }).press('Enter');
    await expect(page).toHaveURL(new RegExp(`#${fragment}$`));
    await expect(page.locator(`#${fragment}`)).toBeFocused();
    await page.goBack();
    await expect(page).not.toHaveURL(/#act-[15]$/);
  }
});
