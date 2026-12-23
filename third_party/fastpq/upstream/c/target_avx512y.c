/* x86-64 with AVX-512 F, BW, DQ and VL, in 256-bit registers. */
#include "machine.h"
#include "api.h"
#ifdef FASTPQ_X86
WITH_AVX2
#define TARGET avx512y
#define POOL_W 4
#define edge_wipe fastpq_edge_wipe_avx2
#define edge_copy fastpq_edge_copy_avx2

/* Keccak */
#define KECCAK_SEEDS avx512y
#include "keccak_x86.h"

/* ML-KEM */
#include "kem_x86.h"

/* ML-DSA */
#define DSA_SAMPLE avx512y
#define DSA_ETA avx2
#define DSA_CHALLENGE avx512y
#define DSA_RING avx512y
#define DSA_TARGETS DSA_DECLARE(avx512y) DSA_DECLARE(avx2)

#include "target.inc"
END_AVX2
#endif
