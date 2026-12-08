import { describe, expect, it } from 'vitest';
import { boundPresentation, formatRoundOffBound } from './act2';

describe('the displayed I2 prediction', () => {
  it.each([
    [0.499, 'decrypt', 'will decrypt', 'good'],
    [0.501, 'fail', 'will fail', 'bad'],
  ] as const)('reports the strict side of %s', (bound, outcome, label, tone) => {
    expect(boundPresentation(bound)).toMatchObject({ outcome, label, tone });
  });

  it('declines to predict from an exact half, with no success or failure colour', () => {
    expect(boundPresentation(0.5)).toEqual({
      outcome: 'tie',
      threshold: 'exactly at the 0.5 threshold',
      label: 'tie-dependent; the strict bound makes no prediction',
    });
  });

  it.each([
    [0.49999, '< 0.5000'],
    [0.5, '0.5000'],
    [0.50001, '> 0.5000'],
    [0.4999, '0.4999'],
  ])('keeps the correct side of the threshold when displaying %s', (bound, displayed) => {
    expect(formatRoundOffBound(bound)).toBe(displayed);
  });
});
