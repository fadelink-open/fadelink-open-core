/**
 * Every cryptographic primitive THIS open core uses, and its FIPS standing — a
 * machine-checkable Cryptographic Bill of Materials (CBOM).
 *
 * "Which algorithms do you use, and are your modules FIPS 140-3 validated?" is
 * the first question on every security questionnaire, and the answer should come
 * from the code, not from memory. `cryptoInventory.test.ts` holds this list to
 * what the core actually imports: add a primitive without an entry (or leave a
 * stale one) and the test fails.
 *
 * This inventory is scoped to the open core (the verifiable-delivery mechanism).
 * It is NOT the full FadeLink product's inventory; the product uses more
 * primitives (e.g. AES-256-GCM, Argon2id, ML-KEM-768) which are out of scope here
 * and not listed, by design.
 *
 * The distinction questionnaires are strict about:
 *   APPROVED  — the ALGORITHM appears in a FIPS standard. Says nothing about the
 *               implementation.
 *   VALIDATED — the MODULE holds a CMVP certificate.
 * This core uses APPROVED algorithms in an UNVALIDATED module (`@noble/*` holds
 * no CMVP certificate, and no JavaScript crypto running in a browser does).
 */

export type FipsStatus =
  /** Named in a FIPS standard. The algorithm is fine; the module is not validated. */
  | 'approved-algorithm'
  /** Not a FIPS algorithm at all. No validated module can make it one. */
  | 'not-approved'
  /** Approved, and only ever used where FIPS does not care (e.g. non-security framing). */
  | 'approved-non-security';

export interface PrimitiveEntry {
  /** How the primitive is imported (its original @noble symbol name). */
  name: string;
  /** The library providing it. */
  module: string;
  standard: string | null;
  status: FipsStatus;
  /** What it protects, in one line. */
  usedFor: string;
  /** Only when status is not 'approved-algorithm': why it is here anyway. */
  note?: string;
}

export const CRYPTO_INVENTORY: readonly PrimitiveEntry[] = [
  {
    name: 'ed25519',
    module: '@noble/curves/ed25519',
    standard: 'FIPS 186-5 (EdDSA, Ed25519)',
    status: 'approved-algorithm',
    usedFor: 'Classical half of the hybrid transparency-log checkpoint signature; verified strictly (zip215:false).',
  },
  {
    name: 'ml_dsa65',
    module: '@noble/post-quantum/ml-dsa',
    standard: 'FIPS 204 (ML-DSA)',
    status: 'approved-algorithm',
    usedFor: 'Post-quantum half of the hybrid (Ed25519 + ML-DSA-65) composite checkpoint signature, via the FIPS 204 external interface.',
  },
  {
    name: 'ml_dsa44',
    module: '@noble/post-quantum/ml-dsa',
    standard: 'FIPS 204 (ML-DSA)',
    status: 'approved-algorithm',
    usedFor: 'Post-quantum witness cosignatures (C2SP tlog-cosignature, algorithm 0x06), pure with an empty context.',
  },
  {
    name: 'sha256',
    module: '@noble/hashes/sha256',
    standard: 'FIPS 180-4',
    status: 'approved-algorithm',
    usedFor: 'Merkle (RFC 6962) tree hashing, leaf/checkpoint/note hashing, and key-hash derivation.',
  },
  {
    name: 'hkdf',
    module: '@noble/hashes/hkdf',
    standard: 'SP 800-56C Rev. 2',
    status: 'approved-algorithm',
    usedFor: 'Domain-separated derivation of the Ed25519 and ML-DSA seeds from a single master seed.',
  },
] as const;

/** Primitives named in a FIPS standard. */
export function approvedAlgorithms(): PrimitiveEntry[] {
  return CRYPTO_INVENTORY.filter((p) => p.status === 'approved-algorithm');
}

/** Primitives a FIPS-constrained deployment would have to replace or justify. */
export function nonApprovedAlgorithms(): PrimitiveEntry[] {
  return CRYPTO_INVENTORY.filter((p) => p.status !== 'approved-algorithm');
}

/**
 * Is any module here CMVP-validated? No — `@noble/*` holds no CMVP certificate,
 * and neither does any JavaScript crypto library running in a browser. Stated as
 * a constant so no one infers compliance from the presence of approved algorithms.
 */
export const CMVP_VALIDATED_MODULE = false;
