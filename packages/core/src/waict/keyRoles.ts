/**
 * Key roles, checked at the EDGES (enrolment, CLI arguments) — not inside `evaluate()`,
 * so the normative refusal set and the frozen policy vectors are unchanged.
 *
 * A trusted LOG key signs checkpoints: `0x01` (Ed25519) or `0xc0` (hybrid). A trusted
 * WITNESS key cosigns them: `0x04` (Ed25519) or `0x06` (ML-DSA-44), C2SP's two.
 * The verifier already refuses a key used in the wrong role (it simply never counts),
 * but silently: a witness key pasted as a log key would only surface later as a
 * confusing `log_signature` refusal. This names the mistake when the key is entered.
 */
import {
  ALG_COSIGNATURE_MLDSA44,
  ALG_COSIGNATURE_V1,
  ALG_ED25519,
  ALG_HYBRID_ED25519_MLDSA65,
  parseVerifierKey,
  type VerifierKey,
} from './note';

export type KeyRole = 'log' | 'witness';

const ROLE_ALGS: Record<KeyRole, readonly number[]> = {
  log: [ALG_ED25519, ALG_HYBRID_ED25519_MLDSA65],
  witness: [ALG_COSIGNATURE_V1, ALG_COSIGNATURE_MLDSA44],
};
const ROLE_HELP: Record<KeyRole, string> = {
  log: '0x01 (Ed25519) or 0xc0 (hybrid)',
  witness: '0x04 (Ed25519 cosignature) or 0x06 (ML-DSA-44 cosignature)',
};

/** Parse a verifier key and require it to be usable in `role`; throws with a clear message otherwise. */
export function parseRoleKey(vkey: string, role: KeyRole): VerifierKey {
  const k = parseVerifierKey(vkey);
  if (!ROLE_ALGS[role].includes(k.alg)) {
    const other: KeyRole = role === 'log' ? 'witness' : 'log';
    const hint = ROLE_ALGS[other].includes(k.alg) ? ` — it looks like a ${other} key` : '';
    throw new Error(`${k.name}: a ${role} key must be ${ROLE_HELP[role]}, not 0x${k.alg.toString(16).padStart(2, '0')}${hint}`);
  }
  return k;
}
