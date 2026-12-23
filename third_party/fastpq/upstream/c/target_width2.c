/* For tests: portable C over a pool of 2 states. */
#include "machine.h"
#include "api.h"
#ifdef FASTPQ_ALL_WIDTHS
#define TARGET width2
#define POOL_W 2
#define POOL_PLAN width2
#define edge_wipe fastpq_edge_wipe_portable
#define edge_copy memmove
#include "target.inc"
#endif
