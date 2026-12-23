/* AArch64 without the SHA-3 instructions. */
#include "machine.h"
#include "api.h"
#ifdef FASTPQ_ARM
#define TARGET neon
#define POOL_W 4
#define edge_wipe fastpq_edge_wipe_neon
#define edge_copy fastpq_edge_copy_neon

/* Keccak */
#define KECCAK_NEON neon
#include "keccak_neon.h"

/* ML-KEM */
#include "kem_neon.h"

/* ML-DSA */
#define DSA_SAMPLE neon
#define DSA_ETA neon
#define DSA_CHALLENGE neon
#define DSA_RING neon
#ifndef DSA_NO_CARRY
#define DSA_CARRY
#endif
#define DSA_TARGETS DSA_DECLARE(neon)

#include "target.inc"
#endif
