import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(
  new URL('../python/solutions/mod6_recovery.py', import.meta.url),
  'utf8',
);
// The control: the worked solution with its key idea removed (no constant residue is added).
const CONTROL = SOLUTION.replace(
  'rhs = [(c + r) % modulus for c, r in zip(info["ciphertext"], info["constant_residue"])]',
  'rhs = [c % modulus for c in info["ciphertext"]]',
);
// A search over every message: wins at n = 8 in a blink, runs out of time at n = 60.
const SEARCH_ALL = `def recover(oracle) -> bytes:
    info = oracle.info()
    n, basis, c = info["n"], info["public_basis"], info["ciphertext"]
    for mask in range(1 << n):
        m = [(mask >> i) & 1 for i in range(n)]
        if all(abs(c[j] - sum(basis[i][j] for i in range(n) if m[i])) == 3 for j in range(n)):
            return bytes(m)
    return bytes(n)
`;

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', {
    timeout: 240_000,
  });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python GGH mod-six recovery Challenge', () => {
  test.setTimeout(360_000);

  test('uses the shared panel, exact callout, legacy redirects and lazy runtime', async ({ page }) => {
    const pyodideRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pyodideRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'ggh-trapdoor-python-kit.zip');
    expect(pyodideRequests).toEqual([]);

    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible();
    }
    expect(pyodideRequests).toEqual([]);
  });

  test('recovers every fresh message, loses without the constant residue, and preserves result lifecycle', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const firstId = await page.locator('#student-state').getAttribute('data-run-id');

    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', firstId!);

    expect(CONTROL).not.toBe(SOLUTION);
    expect(await runBatch(page, CONTROL, 10)).toBe(0);
    const secondId = await page.locator('#student-state').getAttribute('data-run-id');
    expect(secondId).not.toBe(firstId);
    await expect(page.locator('#student-stat-explanation')).toContainText('2⁻⁶⁰');

    await page.locator('#student-run').click();
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', {
      timeout: 240_000,
    });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(secondId);

    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return (bytes(4), bytes(4))\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', {
      timeout: 240_000,
    });
    await expect(page.locator('#student-state')).toContainText('not a whole number from 0 to 255');
  });

  test('refuses misuse with the words the student sees, and a search over every message runs out of time', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    const cases: [string, RegExp][] = [
      ['def recover(oracle) -> bytes:\n    oracle.info()\n    return bytes(59)\n', /exactly 60 bytes, but you sent 59/],
      ['def recover(oracle) -> bytes:\n    oracle.info(0)\n    return bytes(60)\n', /Call oracle\.info\(\) with no argument\./],
      ['def recover(oracle) -> bytes:\n    oracle.info()\n    try:\n        oracle.info()\n    except Exception:\n        pass\n    return bytes(60)\n', /at most 1 calls/],
      [SEARCH_ALL, /exceeded its 4000 ms time limit/],
    ];
    for (const [source, words] of cases) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-trials').fill('10');
      const before = await page.locator('#student-state').getAttribute('data-run-id');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).not.toHaveAttribute('data-run-id', before ?? '', { timeout: 240_000 });
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 240_000 });
      await expect(page.locator('#student-state')).toContainText(words);
      await expect(page.locator('#student-wins')).toHaveText('0');
    }
  });

  test('Challenge and Further reading have zero axe violations in the shipped dark theme', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    const results = await new AxeBuilder({ page }).analyze();
    expect(results.violations).toEqual([]);
  });
});
