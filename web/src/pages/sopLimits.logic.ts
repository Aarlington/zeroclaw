import type { SopList } from '../lib/sops';

// A large Rust usize can lose precision in the JSON reader.
export function runLimit(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

export function sharedRunLimits(list: SopList) {
  const { applied_max_concurrent_total: applied, configured_max_concurrent_total: configured } = list;
  // Older gateways only send definitions. Never infer the engine limit from them.
  if (applied === undefined && configured === undefined) return null;
  return { applied: runLimit(applied), configured: runLimit(configured) };
}
