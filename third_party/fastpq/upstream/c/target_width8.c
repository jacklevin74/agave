/* For tests: portable C over a pool of 8 states. */
#include "machine.h"
#include "api.h"
#ifdef FASTPQ_ALL_WIDTHS
#define TARGET width8
#define POOL_W 8
#define POOL_PLAN avx512
#define edge_wipe fastpq_edge_wipe_portable
#define edge_copy memmove
#include "target.inc"
#endif
