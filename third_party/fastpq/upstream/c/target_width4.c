/* For tests: portable C over a pool of 4 states. */
#include "machine.h"
#include "api.h"
#ifdef FASTPQ_ALL_WIDTHS
#define TARGET width4
#define POOL_W 4
#define POOL_PLAN neon
#define POOL_LONE
#define POOL_WORD(i, j) (26 * (j) + (i))
#define edge_wipe fastpq_edge_wipe_portable
#define edge_copy memmove
#include "target.inc"
#endif
