/* The public functions. Each sets the processor mode for secret data, calls the target's function and restores the mode. */
#include <string.h>
#include "api.h"
#pragma GCC diagnostic ignored "-Warray-parameter" /* fastpq.h declares the array lengths */

/* TARGETS(Y, ...): Y(value of cpu, target, entry code, exit code, ...) */
#define plain_enter(cpu) 0
#define plain_leave(cpu, saved, result) ((void)saved, result)
#if defined(FASTPQ_X86)
#define x86_enter(cpu) fastpq_edge_enter_x86()
#define portable_enter x86_enter /* compilers may vectorize its multiplications */
#define portable_leave(cpu, saved, result) fastpq_edge_leave_sse2(saved, result)
#define avx2_leave(cpu, saved, result) fastpq_edge_leave_avx2(saved, result)
#define avx512_leave(cpu, saved, result) fastpq_edge_leave_avx512(saved, result)
#define MACHINES(Y, ...)                                                             \
  Y(FASTPQ_AVX2, avx2, x86_enter, avx2_leave, __VA_ARGS__)                           \
  Y(FASTPQ_AVX512Y, avx512y, x86_enter, avx512_leave, __VA_ARGS__)                   \
  Y(FASTPQ_AVX512, avx512, x86_enter, avx512_leave, __VA_ARGS__)                     \
  Y(FASTPQ_ZEN, zen, x86_enter, avx512_leave, __VA_ARGS__)
#elif defined(FASTPQ_ARM)
static uint64_t arm_enter(unsigned cpu) {
  return !(cpu & FASTPQ_DIT) ? 0 : cpu & FASTPQ_SB ? fastpq_edge_enter_dit_sb() : fastpq_edge_enter_dit();
}
static int arm_leave(unsigned cpu, uint64_t saved, int result) {
  return cpu & FASTPQ_DIT ? fastpq_edge_leave_dit(saved, result) : fastpq_edge_leave_neon(saved, result);
}
#define portable_enter arm_enter
#define portable_leave arm_leave
#define MACHINES(Y, ...)                                                             \
  Y(FASTPQ_NEON, neon, arm_enter, arm_leave, __VA_ARGS__)                            \
  Y(FASTPQ_SHA3, sha3, arm_enter, arm_leave, __VA_ARGS__)                            \
  Y(FASTPQ_V2, v2, arm_enter, arm_leave, __VA_ARGS__)                                \
  Y(FASTPQ_APPLE, apple, arm_enter, arm_leave, __VA_ARGS__)
#else
#define portable_enter plain_enter
#define portable_leave plain_leave
#define MACHINES(Y, ...)
#if defined(__has_attribute) && __has_attribute(zero_call_used_regs) && (defined(__x86_64__) || defined(__aarch64__))
/* clang ignores the attribute on a definition that follows a call */
__attribute__((zero_call_used_regs("all"))) void fastpq_edge_clear_portable(size_t kib);
#endif
#endif
#ifdef FASTPQ_ALL_WIDTHS /* for tests: the portable code with pools of other widths */
#define WIDTHS(Y, ...)                                                               \
  Y(102, width2, plain_enter, plain_leave, __VA_ARGS__)                              \
  Y(103, width3, plain_enter, plain_leave, __VA_ARGS__)                              \
  Y(104, width4, plain_enter, plain_leave, __VA_ARGS__)                              \
  Y(108, width8, plain_enter, plain_leave, __VA_ARGS__)
#else
#define WIDTHS(Y, ...)
#endif
#define TARGETS(Y, ...)                                                              \
  MACHINES(Y, __VA_ARGS__) WIDTHS(Y, __VA_ARGS__) Y(FASTPQ_PORTABLE, portable, portable_enter, portable_leave, __VA_ARGS__)

/* A prepared key begins with cpu and the bit MADE, which is set once it is complete. If preparation fails, the key is cleared.
 * The low byte names the target that made the key. A key of a target that is not in this build is refused. */
#define MADE 0x80000000u
static unsigned cpu_in(const void *p) {
  unsigned cpu;
  memcpy(&cpu, p, sizeof cpu);
  return cpu;
}
static void seal(void *p, size_t bytes, unsigned cpu, int made) {
  cpu |= MADE;
  if (made)
    memcpy(p, &cpu, sizeof cpu);
  else
    fastpq_edge_wipe_portable(p, bytes);
}
#define OPEN(...) __VA_ARGS__
#define FROM_PARAMETERS(parameters) (unsigned cpu, OPEN parameters)
#define INTO_PARAMETERS(parameters) (unsigned cpu, OPEN parameters)
#define IN_PARAMETERS(parameters) parameters
#define AT_PARAMETERS(parameters) parameters
#define FROM_CPU(p)
#define INTO_CPU(p)
#define IN_CPU(p) unsigned cpu = cpu_in(p); if (!(cpu & MADE)) return 0;
#define AT_CPU(p) unsigned cpu = p;
#define FROM_START(value)
#define INTO_START(value)
#define IN_START(value) if (value == FASTPQ_PORTABLE && (cpu & 255)) return 0;
#define AT_START(value)
#define FROM_END(value, p)
#define INTO_END(value, p) seal(p, sizeof *p, value == FASTPQ_PORTABLE ? cpu & ~255u : cpu, result);
#define IN_END(value, p)
#define AT_END(value, p)
#define OUTER_int int
#define OUTER_void void
#define OUTER_always int
#define VALUE_int(call) call
#define VALUE_void(call) (call, 1)
#define VALUE_always(call) (call, 1)
#define RETURN_int(value) return value
#define RETURN_void(value) (void)(value); return
#define RETURN_always(value) return value

#define PROTOTYPE(value, target, enter, leave, type, name, parameters) INNER_##type fastpq_##name##_##target parameters;
#define CASE(value, target, enter, leave, stack, type, name, arguments, where, p)    \
  if (value == FASTPQ_PORTABLE || (cpu & 255) == value) {                            \
    where##_START(value)                                                             \
    uint64_t saved = enter(cpu);                                                     \
    int result = VALUE_##type(fastpq_##name##_##target arguments);                   \
    where##_END(value, p)                                                            \
    if (value == FASTPQ_PORTABLE)                                                    \
      fastpq_edge_clear_portable(stack);                                             \
    RETURN_##type(leave(cpu, saved, result));                                        \
  }
#define DEFINE(stack, type, name, parameters, arguments, where, p)                   \
  TARGETS(PROTOTYPE, type, name, parameters)                                         \
  OUTER_##type fastpq_##name where##_PARAMETERS(parameters) {                        \
    where##_CPU(p) TARGETS(CASE, (stack), type, name, arguments, where, p)           \
  }
FUNCTIONS(DEFINE)

void fastpq_edge_wipe_portable(void *p, size_t bytes) {
  memset(p, 0, bytes);
  __asm__ volatile("" : : "r"(p) : "memory");
}

/* Compiled routines may spill secrets to the stack, so the full depth of the call is cleared, and also the registers if the
 * compiler supports it. */
#if defined(__has_attribute) && __has_attribute(zero_call_used_regs) && (defined(__x86_64__) || defined(__aarch64__))
__attribute__((zero_call_used_regs("all")))
#endif
__attribute__((noinline)) void fastpq_edge_clear_portable(size_t kib) {
  uint8_t *frames = __builtin_alloca(1024 * kib);
  memset(frames, 0, 1024 * kib);
  __asm__ volatile("" : : "r"(frames) : "memory");
}
