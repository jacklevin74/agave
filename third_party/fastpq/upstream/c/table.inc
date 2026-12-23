/* In test builds: the routines of this target as a table (tests/routines.h). */
#include "../tests/routines.h"
#define SEEDS(kind) \
  static void try##kind(uint64_t *s, size_t mask, bytes seed, const uint64_t *tail) { keccak_seed##kind(s, mask, seed, tail); }
SEEDS(4_72) SEEDS(4_136) SEEDS(4_168) SEEDS(8_72) SEEDS(8_136)
static void clear(uint64_t *s, size_t mask) { keccak_clear(s, mask); }
static void slot(uint64_t lone[25], const uint64_t *s, int j) { slot_out(lone, s, j); }
#define RUNS(n) \
  static void run##n(uint64_t *s, uint8_t *o, bytes a, bytes b, size_t count, size_t step) { keccak_run##n(s, o, a, b, count, step); }
#if defined(keccak_run1) && POOL_W >= 1
RUNS(1)
#else
#define run1 0
#endif
#if defined(keccak_run2) && POOL_W >= 2
RUNS(2)
#else
#define run2 0
#endif
#if defined(keccak_run3) && POOL_W >= 3
RUNS(3)
#else
#define run3 0
#endif
#if defined(keccak_run4) && POOL_W >= 4
RUNS(4)
#else
#define run4 0
#endif
#if defined(keccak_run8) && POOL_W >= 8
RUNS(8)
#else
#define run8 0
#endif
static void chain1(uint64_t *s, uint8_t *o, bytes a, bytes b, size_t count) { (void)b, keccak_chain1(s, o, a, count); }
#if defined(keccak_chain2) && POOL_W >= 2
static void chain2(uint64_t *s, uint8_t *o, bytes a, bytes b, size_t count) { keccak_chain2(s, o, a, b, count); }
#else
#define chain2 0
#endif
#define SET(k, e, d)                                                                                                     \
  static void noise_ntt##k(kem_poly *a, bytes b, kem_poly *t) { kem_noise_ntt##e(a, b, t); }                             \
  static void noise_prepare##k(kem_factor *a, bytes b, kem_poly *t) { kem_noise_prepare##e(a, b, t); }                   \
  static void expand_ntt##k(kem_poly *a, bytes b, kem_poly *t) { EXPAND_NTT(kem_expand_ntt##d(a, b, t)); }               \
  static void expand_prepare##k(kem_factor *a, bytes b, kem_poly *t) { kem_expand_prepare##d(a, b, t); }                 \
  static void u##k(uint8_t *o, const kem_poly *a, const kem_factor *b, bytes n, kem_poly *t) { kem_encrypt_u##k(o, a, b, n, t); } \
  static void v##k(uint8_t *o, const kem_poly *a, const kem_factor *b, bytes n, bytes m, kem_poly *t) {                  \
    kem_encrypt_v##k(o, a, b, n, m, t);                                                                                  \
  }                                                                                                                      \
  static void m##k(uint8_t *o, const kem_poly *a, const kem_factor *b, bytes v, kem_poly *t) { kem_decrypt##k(o, a, b, v, t); } \
  static void uw##k(uint8_t *o, const kem_poly *a, const kem_factor *b, bytes n, kem_poly *t, KEM_LONE) {                \
    kem_encrypt_u##k##_with(o, a, b, n, t, state, block);                                                                \
  }                                                                                                                      \
  static void vw##k(uint8_t *o, const kem_poly *a, const kem_factor *b, bytes n, bytes m, kem_poly *t, KEM_LONE) {       \
    kem_encrypt_v##k##_with(o, a, b, n, m, t, state, block);                                                             \
  }                                                                                                                      \
  static void mw##k(uint8_t *o, const kem_poly *a, const kem_factor *b, bytes v, kem_poly *t, KEM_LONE) {                \
    kem_decrypt##k##_with(o, a, b, v, t, state, block);                                                                  \
  }
#ifdef KEM_KEY_FACTOR
#define EXPAND_NTT(call) call
#else
#define EXPAND_NTT(call) (void)a, (void)b, (void)t
#define KEM_KEY_FACTOR 0
#endif
SET(2, 3, 10) SET(3, 2, 10) SET(4, 2, 11)
#define ROW(k) \
  {noise_ntt##k, noise_prepare##k, expand_ntt##k, expand_prepare##k, kem_key_row##k, u##k, v##k, m##k, uw##k, vw##k, mw##k, kem_select##k}
static void put(uint64_t *s, const uint64_t *lone, size_t j) {
  for (size_t i = 0; i < 25; i++)
    s[POOL_WORD(i, j)] = lone[i];
}
static void try_entries(kem_poly *a, const uint64_t *lone, bytes in, size_t j) {
  pool P[1];
  put(SLOTS, lone, j);
  memcpy(OUT(j, 0), in, 504);
  kem_entries(a, P, 0, j + 1);
}
static int try_entry(int32_t *a, const uint64_t *lone, bytes in, size_t j, size_t at) {
  pool P[1];
  put(SLOTS, lone, j);
  for (size_t b = 0; b < 5; b++)
    memcpy(OUT(j, 168 * ((at + b) % 5)), in + 168 * b, 168);
  return entry(a, P, j, at);
}
static int try_challenge(uint16_t *offsets, const uint64_t *lone, bytes in, size_t j, size_t tau) {
  pool P[1];
  put(SLOTS, lone, j);
  memset(OUT(j, 0), 0, STRIDE), memcpy(OUT(j, 0), in, 136);
  return challenge(offsets, OUT(j, 0), SLOTS, (int)j, tau);
}
const routines T(routines) = {POOL_W, KEM_HAT_BOUND, KEM_KEY_FACTOR, slot,
                              {try4_72, try4_136, try4_168, try8_72, try8_136}, clear,
                              {0, run1, run2, run3, run4, 0, 0, 0, run8}, {0, chain1, chain2},
                              keccak_one, keccak_one136, keccak_one168, kem_sample, kem_unpack12, kem_prepare, kem_pack12,
                              {ROW(2), ROW(3), ROW(4)}, try_entries, try_entry, try_challenge};
