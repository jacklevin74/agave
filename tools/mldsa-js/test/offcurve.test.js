// Native ML-DSA addresses are off the Ed25519 curve. They can own SPL token
// accounts, but `@solana/spl-token` derives an ATA for such an owner only with
// `allowOwnerOffCurve = true`. The vector below is shared with
// `test_offcurve_ata_derivation_vector` (runtime/tests/mldsa_offcurve_compat.rs).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  MlDsaKeypair,
  SYSTEM_PROGRAM_ID,
  buildNativeTx,
  verifyNativeTx,
  isOnCurve,
  bs58encode,
  bs58decode,
  concatBytes,
} from '../src/index.js';

const SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
const BLOCKHASH = '4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM';
const MINT = bs58encode(new Uint8Array(32).fill(7));
const ATA_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
const VECTORS = [
  ['TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', 'EgjaAUDZ9ubSeGfQ2nQnfTNhDhBkazBnYN7s8vNA68Jx'],
  ['TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb', 'G2j6vdhPFJb4FNLyA7dXdmwoU2s8zxutymdojpMCZw4f'],
];

// Solana `find_program_address`: the seeds (the owner among them) may be any
// bytes; only the result must be off the curve.
function findProgramAddress(seeds, programId) {
  for (let bump = 255; bump >= 0; bump--) {
    const h = sha256(
      concatBytes(...seeds, Uint8Array.of(bump), bs58decode(programId), new TextEncoder().encode('ProgramDerivedAddress')),
    );
    if (!isOnCurve(h)) return bs58encode(h);
  }
  throw new Error('no program address');
}

test('ATA of a native (off-curve) ML-DSA owner', () => {
  const keypair = new MlDsaKeypair(44, SEED);
  const owner = keypair.nativeAddress();
  assert.equal(owner, '5EHN7kYgTKYTRqxUgqNNvwcBSW6bKQYGeWxLzM9NtL7L');
  assert.equal(isOnCurve(bs58decode(owner)), false);
  for (const [tokenProgram, expected] of VECTORS) {
    const ata = findProgramAddress([owner, tokenProgram, MINT].map(bs58decode), ATA_PROGRAM);
    assert.equal(ata, expected);

    // CreateIdempotent, paid and signed by the off-curve owner.
    const account = (pubkey, isSigner = false, isWritable = false) => ({ pubkey, isSigner, isWritable });
    const tx = buildNativeTx({
      keypair,
      recentBlockhash: BLOCKHASH,
      instructions: [
        {
          programId: ATA_PROGRAM,
          accounts: [
            account(owner, true, true),
            account(ata, false, true),
            account(owner),
            account(MINT),
            account(SYSTEM_PROGRAM_ID),
            account(tokenProgram),
          ],
          data: Uint8Array.of(1),
        },
      ],
    });
    verifyNativeTx(tx.wire);
  }
});
