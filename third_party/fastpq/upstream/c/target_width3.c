/* For tests: portable C over a pool of 3 states. */
#include "machine.h"
#include "api.h"
#ifdef FASTPQ_ALL_WIDTHS
#define TARGET width3
#define POOL_W 3
#define POOL_PLAN sha3
#define POOL_LONE
#define POOL_WORD(i, j) ((j) == 0 ? (i) : 26 + 2 * (i) + (j) - 1)
#define DSA_CARRY
#define DSA_CARRY_IN_C
#define edge_wipe fastpq_edge_wipe_portable
#define edge_copy memmove
#include "target.inc"
#endif
