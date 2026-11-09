import { describe, expect, it } from 'vitest';
import { redactText, renderSafe } from '../redact.js';

/**
 * Redaction runs on caller- and upstream-controlled text (notes columns,
 * error bodies, log lines), so it must stay linear: a backtracking pattern
 * here is a denial of service. Each input is timed at ~1M and ~4M chars;
 * 4M must finish well inside a generous bound and must not cost much more
 * than 4x the 1M run (a quadratic pattern costs 16x).
 */

const M = 1_000_000;

function repeatTo(unit: string, chars: number): string {
  return unit.repeat(Math.ceil(chars / unit.length));
}

/** Fastest of three runs, in ms, so one GC pause cannot fail the suite. */
function timeIt(fn: () => unknown): number {
  let best = Infinity;
  for (let r = 0; r < 3; r++) {
    const t0 = performance.now();
    fn();
    best = Math.min(best, performance.now() - t0);
  }
  return best;
}

function expectLinear(run: (chars: number) => unknown): void {
  run(64 * 1024); // warm up the JIT
  const t1 = timeIt(() => run(M));
  const t4 = timeIt(() => run(4 * M));
  expect(t4).toBeLessThan(500);
  // Floor t1 so timer noise on a sub-millisecond run cannot fail the ratio.
  expect(t4 / Math.max(t1, 5)).toBeLessThan(8);
}

const textCases: Array<[string, string]> = [
  ['"-eyJ" repeated', '-eyJ'],
  ['"eyJ" repeated', 'eyJ'],
  ['" eyJ" repeated', ' eyJ'],
  ['chained JWT-shaped segments', 'eyJaaaaaaaa.'],
  ['JWT near-misses (short middle segment)', 'eyJaaaaaaaa.bbbbbbb.'],
  ['dots only', '.'],
  ['Bearer near-misses', 'Bearer '],
  ['Bearer followed by whitespace only', 'Bearer \t \t'],
  ['Basic near-misses (7-char credential)', 'Basic AAAAAAA '],
  ['token characters with no separator', 'a'],
];

describe('redaction is linear in the input length', () => {
  it.each(textCases)('redactText on %s', (_name, unit) => {
    expectLinear((chars) => redactText(repeatTo(unit, chars)));
  });

  it('redactText with known secrets', () => {
    expectLinear((chars) => redactText(repeatTo('-eyJ secret-value ', chars), ['secret-value']));
  });

  it('renderSafe on an oversized string', () => {
    expectLinear((chars) => renderSafe(repeatTo('-eyJ', chars), 2_000));
  });

  it('renderSafe on an oversized list page (each item redacted once, not per binary-search step)', () => {
    expectLinear((chars) => {
      const note = repeatTo('-eyJ', chars / 1000);
      const Endpoints = Array.from({ length: 1000 }, (_, i) => ({ EndpointId: `ep-${i}`, note }));
      return renderSafe({ Endpoints, ContinuationToken: 'next-tok-abc' }, 2_000);
    });
  });

  it('renderSafe on a page whose single item exceeds the cap', () => {
    expectLinear((chars) => renderSafe({ Endpoints: [{ note: repeatTo('-eyJ', chars) }], PageNr: 1 }, 2_000));
  });
});
