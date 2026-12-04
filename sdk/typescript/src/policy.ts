import type { Header } from './rwp.js';

export interface Policy { name: string; kem: string; secrecyYears?: number; deprecated?: boolean; description?: string }

export const BUILTIN: Record<string, Policy> = {
  'pq-hybrid': { name: 'pq-hybrid', kem: 'X25519MLKEM768', secrecyYears: 10 },
  'pq-hybrid-25y': { name: 'pq-hybrid-25y', kem: 'X25519MLKEM768', secrecyYears: 25 },
  'legacy-x25519': { name: 'legacy-x25519', kem: 'X25519', secrecyYears: 1, deprecated: true },
};
export const DEFAULT_POLICY = 'pq-hybrid';

/** A file complies when it is labelled with the policy and every recipient uses its KEM. */
export function compliant(h: Header, target: string, policies: Record<string, Policy> = BUILTIN): [boolean, string] {
  const p = policies[target];
  if (!p) return [false, `unknown policy ${JSON.stringify(target)}`];
  if (h.policy !== p.name) return [false, `labelled ${JSON.stringify(h.policy)}, want ${JSON.stringify(p.name)}`];
  for (const r of h.recipients) if (r.type !== p.kem) return [false, `recipient ${r.kid} uses ${r.type}, policy requires ${p.kem}`];
  return [true, ''];
}
