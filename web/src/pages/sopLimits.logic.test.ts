import assert from 'node:assert/strict';
import test from 'node:test';

import { runLimit, sharedRunLimits } from './sopLimits.logic.ts';

test('a saved edit can exceed or fall below the running SOP limit', () => {
  for (const [applied, configured] of [[2, 8], [8, 2], [4, 4], [0, 0]]) {
    assert.deepEqual(sharedRunLimits({
      sops: [],
      applied_max_concurrent_total: applied,
      configured_max_concurrent_total: configured,
    }), { applied, configured });
  }
});

test('missing engine data never falls back to the configured or per-SOP limit', () => {
  const sops = [{ name: 'nightly', version: '1', description: '', max_concurrent: 16 }];
  assert.equal(sharedRunLimits({ sops }), null);
  const list = { sops, configured_max_concurrent_total: 8 };
  assert.deepEqual(sharedRunLimits(list), { applied: null, configured: 8 });
  assert.deepEqual(
    sharedRunLimits({ ...list, applied_max_concurrent_total: null }),
    { applied: null, configured: 8 },
  );
  assert.deepEqual(
    sharedRunLimits({ sops, applied_max_concurrent_total: 2 }),
    { applied: 2, configured: null },
  );
});

test('a run limit must survive JSON as an exact nonnegative integer', () => {
  assert.equal(runLimit(0), 0);
  assert.equal(runLimit(Number.MAX_SAFE_INTEGER), Number.MAX_SAFE_INTEGER);
  for (const value of [-1, 0.5, '2', true, null, NaN, Infinity, JSON.parse('9007199254740993')]) {
    assert.equal(runLimit(value), null);
  }
});
