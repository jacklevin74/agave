#include "fastp_asm_a64.h"
/* Written by gen/main.py.
 * ML-DSA on Neon. */

FASTP_TEXT fastpq_dsa_job_begin_neon
/* XORs the block at x6 into the state at x7 and keeps the result near the end of the scratch at x8. */
  .p2align 6
FASTP_STATIC fastpq_dsa_job_begin_neon
  ldp x16, x12, [x6, #16]
  ldp x11, x9, [x7, #32]
  ldp x10, x13, [x7, #16]
  eor x10, x10, x16
  eor x13, x13, x12
  mov x24, x10
  ldp x14, x17, [x6]
  ldp x16, x15, [x7]
  eor x15, x15, x17
  ldp x12, x17, [x6, #32]
  eor x16, x16, x14
  eor x14, x11, x12
  eor x17, x9, x17
  mov x22, x16
  eor x22, x22, x17
  mov x25, x13
  ror x9, x14, #44
  add x19, x8, #3680
  mov x26, x14
  ror x11, x15, #21
  ror x12, x10, #14
  stp x16, x11, [x19, #208]
  ldp x16, x10, [x7, #64]
  stp x12, x13, [x19, #224]
  ldp x13, x8, [x6, #64]
  FASTP_ADR x21, Ldsa_neon_rounds
  ror x11, x17, #3
  mov x23, x15
  eor x15, x10, x8
  ror x8, x15, #20
  stp x9, x11, [x19, #240]
  eor x16, x16, x13
  ldp x9, x17, [x6, #80]
  ldp x11, x12, [x7, #80]
  ldp x13, x10, [x7, #48]
  mov x20, x19
  eor x17, x12, x17
  ldp x12, x14, [x6, #48]
  eor x14, x10, x14
  eor x24, x24, x14
  ror x10, x16, #28
  stp x10, x8, [x19, #272]
  eor x25, x25, x16
  eor x8, x13, x12
  ror x12, x8, #45
  eor x16, x11, x9
  ldp x9, x10, [x7, #96]
  ror x11, x16, #25
  ror x13, x17, #8
  stp x11, x13, [x19, #288]
  ldp x11, x13, [x6, #96]
  eor x9, x9, x11
  eor x11, x10, x13
  eor x26, x26, x15
  ldp x10, x13, [x7, #112]
  eor x25, x25, x11
  ror x15, x9, #18
  ror x11, x11, #1
  eor x24, x24, x9
  eor x23, x23, x8
  stp x15, x11, [x19, #304]
  ldp x11, x9, [x7, #144]
  eor x22, x22, x16
  ldp x16, x15, [x6, #112]
  eor x8, x10, x16
  ldr x16, [x6, #128]
  eor x26, x26, x8
  eor x13, x13, x15
  eor x22, x22, x13
  ror x14, x14, #61
  stp x12, x14, [x19, #256]
  ror x8, x8, #6
  ldp x10, x14, [x7, #176]
  eor x26, x26, x9
  eor x23, x23, x17
  ldp x6, x12, [x7, #128]
  ror x15, x13, #10
  stp x8, x15, [x19, #320]
  eor x24, x24, x12
  ldp x13, x15, [x7, #160]
  eor x17, x6, x16
  ror x6, x12, #56
  ror x9, x9, #36
  eor x22, x22, x13
  ror x12, x14, #62
  ror x8, x13, #39
  eor x24, x24, x10
  ror x16, x15, #41
  ror x10, x10, #2
  eor x23, x23, x17
  stp x10, x12, [x19, #384]
  ror x13, x17, #15
  stp x8, x16, [x19, #368]
  ldr x16, [x7, #192]
  eor x23, x23, x15
  ror x8, x11, #27
  stp x8, x9, [x19, #352]
  eor x25, x25, x11
  ror x11, x16, #55
  str x11, [x19, #400]
  stp x13, x6, [x19, #336]
  eor x26, x26, x16
  eor x25, x25, x14
  ret
FASTP_END fastpq_dsa_job_begin_neon

FASTP_TEXT fastpq_dsa_job_end_neon
/* Writes the state to x6, and 168 bytes of it to x7. */
  .p2align 6
FASTP_STATIC fastpq_dsa_job_end_neon
  ldp x13, x11, [x19, #240]
  ror x13, x13, #20
  ror x16, x11, #61
  ldp x11, x9, [x19, #272]
  ldp x10, x12, [x19, #288]
  ror x17, x12, #56
  ror x10, x10, #39
  stp x10, x17, [x6, #80]
  stp x13, x16, [x7, #32]
  ldp x15, x14, [x19, #352]
  stp x10, x17, [x7, #80]
  ror x10, x15, #37
  ror x8, x9, #44
  ldp x15, x9, [x19, #256]
  stp x13, x16, [x6, #32]
  ror x15, x15, #19
  ror x13, x14, #28
  stp x10, x13, [x7, #144]
  ror x9, x9, #3
  ror x11, x11, #36
  stp x10, x13, [x6, #144]
  ldp x12, x17, [x19, #368]
  ror x16, x12, #25
  ldr x13, [x19, #400]
  ror x10, x13, #9
  str x10, [x6, #192]
  stp x11, x8, [x7, #64]
  str x16, [x7, #160]
  stp x15, x9, [x6, #48]
  stp x11, x8, [x6, #64]
  ldp x8, x10, [x19, #208]
  ror x10, x10, #43
  stp x8, x10, [x6]
  ldp x12, x13, [x19, #224]
  stp x15, x9, [x7, #48]
  ldp x15, x11, [x19, #336]
  ror x14, x12, #50
  ldp x12, x9, [x19, #320]
  ror x12, x12, #58
  stp x8, x10, [x7]
  ror x17, x17, #23
  ror x9, x9, #54
  stp x16, x17, [x6, #160]
  ror x10, x11, #8
  ror x8, x15, #49
  stp x8, x10, [x7, #128]
  stp x8, x10, [x6, #128]
  ldp x15, x10, [x19, #384]
  stp x12, x9, [x6, #112]
  ror x16, x15, #62
  ldp x8, x11, [x19, #304]
  ror x17, x11, #63
  ror x11, x8, #46
  stp x11, x17, [x6, #96]
  stp x14, x13, [x7, #16]
  stp x12, x9, [x7, #112]
  ror x12, x10, #2
  stp x16, x12, [x6, #176]
  stp x11, x17, [x7, #96]
  stp x14, x13, [x6, #16]
  ret
FASTP_END fastpq_dsa_job_end_neon

FASTP_TEXT fastpq_dsa_key_end_neon
/* With t in [0, q): t1 = (t + 4095) >> 13, and 4096 - t0 = 4096 - t modulo 2^13. From -w at x9 and s2 at x8 to t1 at x6 and t0 at x7. */
  .p2align 6
FASTP_STATIC fastpq_dsa_key_end_neon
  FASTP_ADR x14, Ldsa_neon_down20
  FASTP_ADR x15, Ldsa_neon_down26
  movz w11, #4095
  FASTP_ADR x17, Ldsa_neon_squeeze40
  FASTP_ADR x12, Ldsa_neon_up26
  movz w10, #65535
  movk w10, #1023, lsl #16
  dup v0.4s, w11
  ldr q5, [x12]
  dup v4.4s, w10
  FASTP_ADR x12, Ldsa_neon_squeeze52
  movz w11, #57345
  movz x13, #4
  ldr q2, [x14]
  ldr q6, [x15]
  FASTP_ADR x15, Ldsa_neon_up20
  ldr q1, [x15]
  movk w11, #127, lsl #16
  dup v3.4s, w11
  .p2align 4
Lfastpq_dsa_key_end_neon_loop1:
  ldp q27, q17, [x8]
  ldp q8, q10, [x9, #768]
  ldp q31, q13, [x9, #256]
  sxtl2 v19.8h, v27.16b
  ldp q24, q25, [x9]
  ssubw2 v15.4s, v8.4s, v19.8h
  neg v14.4s, v15.4s
  add v18.4s, v14.4s, v3.4s
  sxtl v20.8h, v17.8b
  ldp q29, q12, [x9, #512]
  ssubw2 v26.4s, v13.4s, v20.8h
  sxtl v13.8h, v27.8b
  umin v28.4s, v14.4s, v18.4s
  ssubw2 v11.4s, v31.4s, v13.8h
  ssubw v14.4s, v24.4s, v13.4h
  ssubw v22.4s, v29.4s, v19.4h
  ssubw v19.4s, v25.4s, v20.4h
  neg v19.4s, v19.4s
  neg v24.4s, v22.4s
  add v22.4s, v28.4s, v0.4s
  sxtl2 v17.8h, v17.16b
  add v25.4s, v24.4s, v3.4s
  umin v20.4s, v24.4s, v25.4s
  add v27.4s, v20.4s, v0.4s
  neg v15.4s, v14.4s
  add v14.4s, v15.4s, v3.4s
  umin v23.4s, v15.4s, v14.4s
  add v24.4s, v23.4s, v0.4s
  ssubw2 v30.4s, v10.4s, v17.8h
  ushr v25.4s, v24.4s, #13
  uzp2 v23.4s, v27.4s, v22.4s
  ssubw v9.4s, v12.4s, v17.4h
  neg v15.4s, v9.4s
  neg v14.4s, v11.4s
  add v31.4s, v19.4s, v3.4s
  add x9, x9, #32
  add v18.4s, v14.4s, v3.4s
  umin v28.4s, v14.4s, v18.4s
  add v13.4s, v28.4s, v0.4s
  umin v11.4s, v19.4s, v31.4s
  add v29.4s, v11.4s, v0.4s
  uzp2 v7.4s, v24.4s, v13.4s
  uzp1 v8.4s, v27.4s, v22.4s
  ldp q21, q12, [x8, #32]
  sxtl2 v28.8h, v21.16b
  uzp1 v17.4s, v24.4s, v13.4s
  sli v17.4s, v7.4s, #13
  neg v10.4s, v30.4s
  ushr v13.4s, v13.4s, #13
  bic v7.16b, v4.16b, v17.16b
  add v24.4s, v15.4s, v3.4s
  umin v30.4s, v15.4s, v24.4s
  sli v8.4s, v23.4s, #13
  ushr v31.4s, v29.4s, #13
  neg v19.4s, v26.4s
  add v26.4s, v19.4s, v3.4s
  umin v17.4s, v19.4s, v26.4s
  bic v19.16b, v4.16b, v8.16b
  add v24.4s, v10.4s, v3.4s
  ldp q11, q16, [x9, #512]
  umin v14.4s, v10.4s, v24.4s
  add v20.4s, v17.4s, v0.4s
  uzp1 v9.4s, v29.4s, v20.4s
  ssubw v15.4s, v11.4s, v28.4h
  ushr v23.4s, v27.4s, #13
  ushr v24.4s, v20.4s, #13
  uzp1 v10.4s, v25.4s, v13.4s
  uzp2 v18.4s, v25.4s, v13.4s
  ushr v25.4s, v22.4s, #13
  ldp q17, q22, [x9, #256]
  uzp1 v11.4s, v23.4s, v25.4s
  add v27.4s, v14.4s, v0.4s
  sli v10.4s, v18.4s, #10
  ushl v8.4s, v19.4s, v5.4s
  ushl v8.2d, v8.2d, v6.2d
  uzp1 v19.4s, v31.4s, v24.4s
  uzp2 v24.4s, v31.4s, v24.4s
  ushl v7.4s, v7.4s, v5.4s
  add v14.4s, v30.4s, v0.4s
  sxtl v30.8h, v21.8b
  ldp q26, q13, [x9, #768]
  ssubw2 v18.4s, v26.4s, v28.8h
  neg v18.4s, v18.4s
  uzp2 v26.4s, v23.4s, v25.4s
  uzp2 v21.4s, v29.4s, v20.4s
  sxtl2 v31.8h, v12.16b
  sxtl v12.8h, v12.8b
  ushr v28.4s, v14.4s, #13
  ssubw2 v29.4s, v13.4s, v31.8h
  sli v9.4s, v21.4s, #13
  ssubw2 v25.4s, v17.4s, v30.8h
  ssubw2 v17.4s, v22.4s, v12.8h
  ldp q13, q20, [x9]
  ssubw v21.4s, v13.4s, v30.4h
  ushr v23.4s, v27.4s, #13
  sli v11.4s, v26.4s, #10
  uzp2 v30.4s, v14.4s, v27.4s
  uzp1 v26.4s, v14.4s, v27.4s
  neg v25.4s, v25.4s
  add v22.4s, v25.4s, v3.4s
  neg v15.4s, v15.4s
  bic v9.16b, v4.16b, v9.16b
  add x9, x9, #32
  neg v27.4s, v21.4s
  ssubw v13.4s, v20.4s, v12.4h
  add v12.4s, v18.4s, v3.4s
  umin v25.4s, v25.4s, v22.4s
  sli v26.4s, v30.4s, #13
  add x8, x8, #64
  umin v12.4s, v18.4s, v12.4s
  ushl v18.4s, v10.4s, v1.4s
  ssubw v20.4s, v16.4s, v31.4h
  neg v31.4s, v20.4s
  add v25.4s, v25.4s, v0.4s
  sli v19.4s, v24.4s, #10
  add v30.4s, v15.4s, v3.4s
  add v20.4s, v31.4s, v3.4s
  add v12.4s, v12.4s, v0.4s
  umin v31.4s, v31.4s, v20.4s
  umin v30.4s, v15.4s, v30.4s
  uzp1 v16.4s, v28.4s, v23.4s
  uzp2 v24.4s, v28.4s, v23.4s
  bic v15.16b, v4.16b, v26.16b
  ushl v21.4s, v19.4s, v1.4s
  ushl v19.2d, v18.2d, v2.2d
  ushl v20.4s, v11.4s, v1.4s
  neg v11.4s, v17.4s
  add v14.4s, v27.4s, v3.4s
  neg v23.4s, v29.4s
  ushl v10.4s, v15.4s, v5.4s
  ushl v21.2d, v21.2d, v2.2d
  umin v15.4s, v27.4s, v14.4s
  add v27.4s, v15.4s, v0.4s
  uzp2 v26.4s, v27.4s, v25.4s
  ushr v17.4s, v27.4s, #13
  sli v16.4s, v24.4s, #10
  add v30.4s, v30.4s, v0.4s
  uzp1 v15.4s, v30.4s, v12.4s
  uzp2 v22.4s, v30.4s, v12.4s
  sli v15.4s, v22.4s, #13
  ushr v14.4s, v30.4s, #13
  ushr v18.4s, v25.4s, #13
  uzp2 v29.4s, v17.4s, v18.4s
  ushl v22.4s, v16.4s, v1.4s
  ushl v22.2d, v22.2d, v2.2d
  ldr q30, [x12, #16]
  add v24.4s, v11.4s, v3.4s
  bic v15.16b, v4.16b, v15.16b
  neg v28.4s, v13.4s
  uzp1 v13.4s, v27.4s, v25.4s
  ushl v9.4s, v9.4s, v5.4s
  sli v13.4s, v26.4s, #13
  ldr q27, [x17]
  ushl v20.2d, v20.2d, v2.2d
  add v16.4s, v28.4s, v3.4s
  umin v16.4s, v28.4s, v16.4s
  ushr v26.4s, v12.4s, #13
  add v16.4s, v16.4s, v0.4s
  uzp1 v17.4s, v17.4s, v18.4s
  tbl v27.16b, {v19.16b, v20.16b}, v27.16b
  ushr v18.4s, v16.4s, #13
  umin v25.4s, v11.4s, v24.4s
  add v19.4s, v25.4s, v0.4s
  sli v17.4s, v29.4s, #10
  bic v13.16b, v4.16b, v13.16b
  ushl v9.2d, v9.2d, v6.2d
  uzp2 v29.4s, v14.4s, v26.4s
  uzp1 v24.4s, v14.4s, v26.4s
  ushl v13.4s, v13.4s, v5.4s
  ushl v11.2d, v13.2d, v6.2d
  uzp1 v25.4s, v16.4s, v19.4s
  ushl v12.4s, v15.4s, v5.4s
  uzp2 v16.4s, v16.4s, v19.4s
  add v15.4s, v23.4s, v3.4s
  ushr v13.4s, v19.4s, #13
  sli v24.4s, v29.4s, #10
  ushl v7.2d, v7.2d, v6.2d
  ldr q14, [x12, #112]
  ldr q29, [x17, #16]
  str q27, [x6], #16
  ushl v10.2d, v10.2d, v6.2d
  uzp1 v26.4s, v18.4s, v13.4s
  tbl v14.16b, {v7.16b, v8.16b}, v14.16b
  uzp2 v19.4s, v18.4s, v13.4s
  tbl v18.16b, {v8.16b, v9.16b}, v30.16b
  ldr q28, [x17, #48]
  umin v27.4s, v23.4s, v15.4s
  sli v26.4s, v19.4s, #10
  tbl v21.16b, {v20.16b, v21.16b, v22.16b}, v29.16b
  add v27.4s, v27.4s, v0.4s
  add v19.4s, v31.4s, v0.4s
  uzp1 v20.4s, v19.4s, v27.4s
  ushr v31.4s, v27.4s, #13
  ldr q15, [x12, #128]
  sli v25.4s, v16.4s, #13
  ldr q13, [x12]
  uzp2 v29.4s, v19.4s, v27.4s
  sli v20.4s, v29.4s, #13
  ldr q27, [x12, #144]
  str q21, [x6], #16
  ldr q21, [x12, #80]
  ushl v23.4s, v17.4s, v1.4s
  ushl v26.4s, v26.4s, v1.4s
  tbl v13.16b, {v7.16b, v8.16b}, v13.16b
  bic v16.16b, v4.16b, v25.16b
  ushl v25.2d, v26.2d, v2.2d
  orr v7.16b, v13.16b, v14.16b
  tbl v15.16b, {v8.16b, v9.16b}, v15.16b
  ldr q30, [x12, #208]
  ushl v24.4s, v24.4s, v1.4s
  ushr v19.4s, v19.4s, #13
  uzp1 v29.4s, v19.4s, v31.4s
  orr v18.16b, v18.16b, v15.16b
  ushl v12.2d, v12.2d, v6.2d
  tbl v27.16b, {v9.16b, v10.16b}, v27.16b
  ushl v13.4s, v16.4s, v5.4s
  ushl v13.2d, v13.2d, v6.2d
  ushl v23.2d, v23.2d, v2.2d
  ldr q8, [x12, #32]
  bic v26.16b, v4.16b, v20.16b
  ldr q20, [x17, #32]
  ushl v17.4s, v26.4s, v5.4s
  ushl v14.2d, v17.2d, v6.2d
  tbl v22.16b, {v22.16b, v23.16b}, v20.16b
  uzp2 v26.4s, v19.4s, v31.4s
  sli v29.4s, v26.4s, #10
  ldr q31, [x12, #160]
  ushl v20.4s, v29.4s, v1.4s
  tbl v15.16b, {v9.16b, v10.16b}, v8.16b
  orr v19.16b, v15.16b, v27.16b
  str q7, [x7], #16
  ldr q16, [x12, #176]
  str q18, [x7], #16
  ldr q15, [x12, #48]
  ldr q17, [x12, #192]
  tbl v26.16b, {v10.16b, v11.16b}, v15.16b
  ldr q7, [x17, #64]
  str q22, [x6], #16
  tbl v31.16b, {v10.16b, v11.16b}, v31.16b
  orr v8.16b, v26.16b, v31.16b
  ushl v26.2d, v20.2d, v2.2d
  tbl v7.16b, {v25.16b, v26.16b}, v7.16b
  ushl v24.2d, v24.2d, v2.2d
  tbl v18.16b, {v23.16b, v24.16b, v25.16b}, v28.16b
  tbl v16.16b, {v11.16b, v12.16b, v13.16b}, v16.16b
  str q18, [x6], #16
  str q19, [x7], #16
  ldr q22, [x12, #64]
  str q8, [x7], #16
  ldr q15, [x12, #96]
  tbl v25.16b, {v11.16b, v12.16b, v13.16b}, v22.16b
  tbl v24.16b, {v14.16b}, v15.16b
  orr v27.16b, v25.16b, v16.16b
  str q27, [x7], #16
  tbl v20.16b, {v14.16b}, v30.16b
  orr v18.16b, v24.16b, v20.16b
  tbl v29.16b, {v13.16b, v14.16b}, v17.16b
  str q7, [x6], #16
  tbl v27.16b, {v13.16b, v14.16b}, v21.16b
  orr v27.16b, v27.16b, v29.16b
  str q27, [x7], #16
  str d18, [x7], #8
  subs x13, x13, #1
  b.ne Lfastpq_dsa_key_end_neon_loop1
  ret
FASTP_END fastpq_dsa_key_end_neon

FASTP_TEXT fastpq_dsa_plain_head_neon
/* The first NTT layers for the 32-bit words at x7, stored to x6. */
  .p2align 6
FASTP_STATIC fastpq_dsa_plain_head_neon
  FASTP_ADR x8, Ldsa_neon_head
  movz x9, #4
  ldr q0, [x8]
  .p2align 4
Lfastpq_dsa_plain_head_neon_loop1:
  ldr q21, [x7, #576]
  mul v23.4s, v21.4s, v0.s[2]
  sqrdmulh v19.4s, v21.4s, v0.s[3]
  shl v1.4s, v19.4s, #13
  ldr q24, [x7, #960]
  mul v17.4s, v24.4s, v0.s[2]
  ldr q28, [x7, #832]
  sqrdmulh v5.4s, v28.4s, v0.s[3]
  ldr q30, [x7, #640]
  ldr q4, [x7, #704]
  mul v26.4s, v4.4s, v0.s[2]
  ldr q27, [x7, #128]
  ldr q18, [x7, #768]
  sqrdmulh v6.4s, v4.4s, v0.s[3]
  sub v2.4s, v26.4s, v6.4s
  sqrdmulh v4.4s, v18.4s, v0.s[3]
  sqrdmulh v3.4s, v24.4s, v0.s[3]
  mul v31.4s, v28.4s, v0.s[2]
  mul v16.4s, v30.4s, v0.s[2]
  sqrdmulh v25.4s, v30.4s, v0.s[3]
  sub v24.4s, v23.4s, v19.4s
  ldr q29, [x7, #512]
  shl v20.4s, v5.4s, #13
  sub v26.4s, v31.4s, v5.4s
  add v26.4s, v26.4s, v20.4s
  shl v22.4s, v6.4s, #13
  ldr q7, [x7, #448]
  mls v16.4s, v25.4s, v0.s[0]
  mls v17.4s, v3.4s, v0.s[0]
  add v28.4s, v7.4s, v17.4s
  shl v23.4s, v22.4s, #10
  add v22.4s, v2.4s, v22.4s
  ldr q30, [x7, #896]
  shl v5.4s, v20.4s, #10
  ldr q2, [x8, #16]
  mul v6.4s, v18.4s, v0.s[2]
  sqrdmulh v3.4s, v30.4s, v0.s[3]
  sub v19.4s, v22.4s, v23.4s
  sqrdmulh v25.4s, v28.4s, v2.s[1]
  mul v31.4s, v28.4s, v2.s[0]
  sub v28.4s, v26.4s, v5.4s
  shl v18.4s, v1.4s, #10
  add v1.4s, v24.4s, v1.4s
  mul v26.4s, v30.4s, v0.s[2]
  shl v5.4s, v3.4s, #13
  ldr q21, [x7, #320]
  sub v24.4s, v26.4s, v3.4s
  sub v26.4s, v7.4s, v17.4s
  sqrdmulh v30.4s, v29.4s, v0.s[3]
  add v3.4s, v24.4s, v5.4s
  mul v22.4s, v29.4s, v0.s[2]
  sub v20.4s, v1.4s, v18.4s
  ldr q17, [x7, #192]
  add v23.4s, v21.4s, v28.4s
  mls v22.4s, v30.4s, v0.s[0]
  shl v18.4s, v25.4s, #13
  sub v21.4s, v21.4s, v28.4s
  ldr q1, [x7, #64]
  sub v29.4s, v31.4s, v25.4s
  add v28.4s, v1.4s, v20.4s
  add v7.4s, v27.4s, v16.4s
  sub v27.4s, v27.4s, v16.4s
  sub v31.4s, v1.4s, v20.4s
  shl v24.4s, v5.4s, #10
  sub v20.4s, v3.4s, v24.4s
  ldr q5, [x7, #384]
  mls v6.4s, v4.4s, v0.s[0]
  sub v1.4s, v17.4s, v19.4s
  shl v25.4s, v18.4s, #10
  add v16.4s, v29.4s, v18.4s
  add v30.4s, v17.4s, v19.4s
  add v24.4s, v5.4s, v20.4s
  ldr q29, [x7]
  sqrdmulh v3.4s, v24.4s, v2.s[1]
  shl v17.4s, v3.4s, #13
  mul v4.4s, v24.4s, v2.s[0]
  sub v18.4s, v4.4s, v3.4s
  add v18.4s, v18.4s, v17.4s
  sub v24.4s, v29.4s, v22.4s
  shl v4.4s, v17.4s, #10
  add v17.4s, v29.4s, v22.4s
  sqrdmulh v22.4s, v23.4s, v2.s[1]
  ldr q29, [x7, #256]
  sub v3.4s, v5.4s, v20.4s
  sqrdmulh v5.4s, v21.4s, v2.s[3]
  mul v21.4s, v21.4s, v2.s[2]
  mul v20.4s, v26.4s, v2.s[2]
  sub v4.4s, v18.4s, v4.4s
  sub v18.4s, v29.4s, v6.4s
  add v6.4s, v29.4s, v6.4s
  mul v23.4s, v23.4s, v2.s[0]
  sub v16.4s, v16.4s, v25.4s
  sqrdmulh v29.4s, v26.4s, v2.s[3]
  mls v23.4s, v22.4s, v0.s[0]
  add v25.4s, v28.4s, v23.4s
  sub v26.4s, v20.4s, v29.4s
  sub v20.4s, v28.4s, v23.4s
  sub v19.4s, v30.4s, v16.4s
  sub v28.4s, v21.4s, v5.4s
  shl v23.4s, v29.4s, #13
  sqrdmulh v29.4s, v6.4s, v2.s[1]
  add v22.4s, v30.4s, v16.4s
  shl v16.4s, v23.4s, #10
  mul v30.4s, v3.4s, v2.s[2]
  mul v6.4s, v6.4s, v2.s[0]
  shl v21.4s, v29.4s, #13
  sub v29.4s, v6.4s, v29.4s
  add v6.4s, v29.4s, v21.4s
  sub v29.4s, v7.4s, v4.4s
  add v4.4s, v7.4s, v4.4s
  mul v7.4s, v18.4s, v2.s[2]
  sqrdmulh v18.4s, v18.4s, v2.s[3]
  shl v21.4s, v21.4s, #10
  sqrdmulh v2.4s, v3.4s, v2.s[3]
  mls v7.4s, v18.4s, v0.s[0]
  add v18.4s, v26.4s, v23.4s
  sub v6.4s, v6.4s, v21.4s
  shl v5.4s, v5.4s, #13
  ldr q23, [x8, #32]
  mls v30.4s, v2.4s, v0.s[0]
  mul v3.4s, v22.4s, v23.s[0]
  sub v26.4s, v18.4s, v16.4s
  shl v16.4s, v5.4s, #10
  sub v2.4s, v17.4s, v6.4s
  sqrdmulh v21.4s, v22.4s, v23.s[1]
  mls v3.4s, v21.4s, v0.s[0]
  mul v22.4s, v4.4s, v23.s[0]
  add v18.4s, v28.4s, v5.4s
  sub v5.4s, v18.4s, v16.4s
  sub v16.4s, v27.4s, v30.4s
  sqrdmulh v4.4s, v4.4s, v23.s[1]
  sub v22.4s, v22.4s, v4.4s
  sub v18.4s, v1.4s, v26.4s
  add v28.4s, v24.4s, v7.4s
  add v21.4s, v1.4s, v26.4s
  sqrdmulh v26.4s, v29.4s, v23.s[3]
  add v6.4s, v17.4s, v6.4s
  add v1.4s, v27.4s, v30.4s
  sub v27.4s, v24.4s, v7.4s
  shl v30.4s, v26.4s, #13
  mul v24.4s, v29.4s, v23.s[2]
  sub v24.4s, v24.4s, v26.4s
  add v17.4s, v31.4s, v5.4s
  sqrdmulh v7.4s, v19.4s, v23.s[3]
  shl v29.4s, v4.4s, #13
  add v24.4s, v24.4s, v30.4s
  sub v4.4s, v31.4s, v5.4s
  shl v30.4s, v30.4s, #10
  add v26.4s, v22.4s, v29.4s
  mul v31.4s, v19.4s, v23.s[2]
  mls v31.4s, v7.4s, v0.s[0]
  ldr q23, [x8, #48]
  mul v5.4s, v21.4s, v23.s[0]
  sqrdmulh v21.4s, v21.4s, v23.s[1]
  shl v7.4s, v29.4s, #10
  sub v22.4s, v26.4s, v7.4s
  add v7.4s, v25.4s, v3.4s
  sub v29.4s, v5.4s, v21.4s
  sub v5.4s, v25.4s, v3.4s
  sub v24.4s, v24.4s, v30.4s
  sub v30.4s, v6.4s, v22.4s
  mul v3.4s, v1.4s, v23.s[0]
  shl v19.4s, v21.4s, #13
  sqrdmulh v21.4s, v1.4s, v23.s[1]
  add v1.4s, v29.4s, v19.4s
  shl v25.4s, v19.4s, #10
  add v26.4s, v6.4s, v22.4s
  sub v22.4s, v3.4s, v21.4s
  add v19.4s, v20.4s, v31.4s
  sub v25.4s, v1.4s, v25.4s
  sub v6.4s, v20.4s, v31.4s
  mul v3.4s, v18.4s, v23.s[2]
  sqrdmulh v31.4s, v18.4s, v23.s[3]
  sub v20.4s, v3.4s, v31.4s
  mul v3.4s, v16.4s, v23.s[2]
  sqrdmulh v23.4s, v16.4s, v23.s[3]
  add v18.4s, v2.4s, v24.4s
  ldr q29, [x8, #64]
  sqrdmulh v1.4s, v7.4s, v29.s[1]
  mls v3.4s, v23.4s, v0.s[0]
  sub v16.4s, v2.4s, v24.4s
  shl v23.4s, v21.4s, #13
  mul v21.4s, v7.4s, v29.s[0]
  mls v21.4s, v1.4s, v0.s[0]
  shl v24.4s, v31.4s, #13
  add v20.4s, v20.4s, v24.4s
  sub v7.4s, v26.4s, v21.4s
  ldr q2, [x8, #80]
  add v31.4s, v17.4s, v25.4s
  add v22.4s, v22.4s, v23.4s
  sqrdmulh v1.4s, v5.4s, v29.s[3]
  mul v5.4s, v5.4s, v29.s[2]
  shl v29.4s, v1.4s, #13
  shl v24.4s, v24.4s, #10
  sub v17.4s, v17.4s, v25.4s
  sub v25.4s, v5.4s, v1.4s
  sub v1.4s, v20.4s, v24.4s
  shl v23.4s, v23.4s, #10
  sqrdmulh v5.4s, v19.4s, v2.s[1]
  mul v24.4s, v19.4s, v2.s[0]
  sub v19.4s, v22.4s, v23.4s
  add v20.4s, v28.4s, v19.4s
  sub v23.4s, v28.4s, v19.4s
  add v22.4s, v4.4s, v1.4s
  sub v28.4s, v4.4s, v1.4s
  sub v1.4s, v27.4s, v3.4s
  mul v4.4s, v6.4s, v2.s[2]
  add v19.4s, v27.4s, v3.4s
  add v3.4s, v25.4s, v29.4s
  add v26.4s, v26.4s, v21.4s
  ldr q27, [x8, #96]
  sqrdmulh v21.4s, v31.4s, v27.s[1]
  mul v25.4s, v31.4s, v27.s[0]
  shl v31.4s, v5.4s, #13
  stp q26, q7, [x6]
  shl v7.4s, v29.4s, #10
  sub v29.4s, v25.4s, v21.4s
  sqrdmulh v25.4s, v6.4s, v2.s[3]
  sub v24.4s, v24.4s, v5.4s
  sub v3.4s, v3.4s, v7.4s
  shl v7.4s, v31.4s, #10
  add v31.4s, v24.4s, v31.4s
  mls v4.4s, v25.4s, v0.s[0]
  ldr q2, [x8, #112]
  sqrdmulh v26.4s, v28.4s, v2.s[3]
  shl v6.4s, v21.4s, #13
  sub v21.4s, v30.4s, v3.4s
  mul v28.4s, v28.4s, v2.s[2]
  sqrdmulh v5.4s, v17.4s, v27.s[3]
  add v24.4s, v30.4s, v3.4s
  sub v7.4s, v31.4s, v7.4s
  add v30.4s, v18.4s, v7.4s
  sub v28.4s, v28.4s, v26.4s
  mul v25.4s, v22.4s, v2.s[0]
  shl v26.4s, v26.4s, #13
  mul v17.4s, v17.4s, v27.s[2]
  add x7, x7, #16
  shl v31.4s, v26.4s, #10
  add v29.4s, v29.4s, v6.4s
  sqrdmulh v22.4s, v22.4s, v2.s[1]
  shl v2.4s, v22.4s, #13
  shl v3.4s, v6.4s, #10
  add v6.4s, v28.4s, v26.4s
  sub v18.4s, v18.4s, v7.4s
  sub v29.4s, v29.4s, v3.4s
  shl v27.4s, v2.4s, #10
  stp q30, q18, [x6, #64]
  sub v18.4s, v25.4s, v22.4s
  add v22.4s, v18.4s, v2.4s
  mls v17.4s, v5.4s, v0.s[0]
  sub v26.4s, v23.4s, v17.4s
  sub v7.4s, v6.4s, v31.4s
  add v5.4s, v23.4s, v17.4s
  add v18.4s, v20.4s, v29.4s
  sub v2.4s, v16.4s, v4.4s
  sub v31.4s, v1.4s, v7.4s
  add v7.4s, v1.4s, v7.4s
  stp q7, q31, [x6, #224]
  sub v6.4s, v20.4s, v29.4s
  sub v23.4s, v22.4s, v27.4s
  stp q18, q6, [x6, #128]
  add v6.4s, v19.4s, v23.4s
  add v27.4s, v16.4s, v4.4s
  stp q24, q21, [x6, #32]
  sub v23.4s, v19.4s, v23.4s
  stp q6, q23, [x6, #192]
  stp q5, q26, [x6, #160]
  stp q27, q2, [x6, #96]
  add x6, x6, #256
  subs x9, x9, #1
  b.ne Lfastpq_dsa_plain_head_neon_loop1
  ret
FASTP_END fastpq_dsa_plain_head_neon

FASTP_TEXT fastpq_dsa_ntt_small_neon
/* The negated NTT of s, bounded by 4.1 q in absolute value. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_ntt_small_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  movi v0.2d, #0
  add x3, x2, #1024
  movz x4, #16
  .p2align 4
Lfastpq_dsa_ntt_small_neon_loop1:
  ldr q1, [x1], #16
  ssubl v2.8h, v0.8b, v1.8b
  ssubl2 v1.8h, v0.16b, v1.16b
  sxtl v3.4s, v2.4h
  sxtl2 v2.4s, v2.8h
  stp q3, q2, [x3], #32
  sxtl v2.4s, v1.4h
  sxtl2 v3.4s, v1.8h
  stp q2, q3, [x3], #32
  subs x4, x4, #1
  b.ne Lfastpq_dsa_ntt_small_neon_loop1
  mov x6, x2
  add x7, x2, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x2
  bl fastpq_dsa_forward_tail_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_ntt_small_neon

FASTP_TEXT fastpq_dsa_prepare_t1_neon
/* The negated NTT of t1 2^13, bounded by 5.1 q in absolute value. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_prepare_t1_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  FASTP_ADR x10, Ldsa_neon_fields10
  ldp q0, q1, [x10]
  movz w9, #57344
  movk w9, #127, lsl #16
  add x5, x2, #1024
  movz x6, #16
  dup v3.4s, w9
  ldr q2, [x10, #32]
  .p2align 4
Lfastpq_dsa_prepare_t1_neon_loop1:
  ldur d20, [x1, #5]
  ldur d6, [x1, #12]
  ldr d23, [x1]
  ldur d12, [x1, #10]
  tbl v21.16b, {v23.16b}, v0.16b
  tbl v6.16b, {v6.16b}, v1.16b
  tbl v13.16b, {v20.16b}, v0.16b
  ushl v11.4s, v13.4s, v2.4s
  ushl v26.4s, v6.4s, v2.4s
  tbl v12.16b, {v12.16b}, v0.16b
  ushl v16.4s, v21.4s, v2.4s
  and v29.16b, v11.16b, v3.16b
  and v31.16b, v16.16b, v3.16b
  neg v29.4s, v29.4s
  neg v19.4s, v31.4s
  stp q19, q29, [x5], #32
  ushl v18.4s, v12.4s, v2.4s
  and v6.16b, v26.16b, v3.16b
  neg v7.4s, v6.4s
  and v20.16b, v18.16b, v3.16b
  neg v17.4s, v20.4s
  stp q17, q7, [x5], #32
  add x1, x1, #20
  subs x6, x6, #1
  b.ne Lfastpq_dsa_prepare_t1_neon_loop1
  mov x6, x2
  add x7, x2, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x2
  bl fastpq_dsa_forward_tail_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_prepare_t1_neon

FASTP_TEXT fastpq_dsa_forward_tail_neon
/* The NTT layers on b3..b0, from the 1024 bytes at x7 to the hat at x6. Each layer adds at most 0.51 q. */
  .p2align 6
FASTP_STATIC fastpq_dsa_forward_tail_neon
  FASTP_ADR x9, Ldsa_neon_tail
  movz w8, #57345
  movk w8, #127, lsl #16
  movz x10, #4
  dup v0.4s, w8
  .p2align 4
Lfastpq_dsa_forward_tail_neon_loop1:
  ldp q26, q19, [x7, #768]
  ldr d30, [x9]
  ldr d22, [x9, #160]
  mul v7.4s, v19.4s, v22.s[0]
  mul v9.4s, v26.4s, v30.s[0]
  sqrdmulh v1.4s, v19.4s, v22.s[1]
  sqrdmulh v31.4s, v26.4s, v30.s[1]
  ldr d18, [x9, #320]
  shl v6.4s, v31.4s, #13
  ldp q8, q25, [x7, #800]
  ldr d2, [x9, #480]
  sub v27.4s, v9.4s, v31.4s
  ldr d17, [x9]
  sqrdmulh v30.4s, v25.4s, v2.s[1]
  add v9.4s, v27.4s, v6.4s
  mul v27.4s, v25.4s, v2.s[0]
  ldr d25, [x9, #176]
  ldr d16, [x9, #320]
  mls v27.4s, v30.4s, v0.4s
  mls v7.4s, v1.4s, v0.4s
  ldp q24, q26, [x7, #256]
  ldp q22, q21, [x7, #544]
  sqrdmulh v4.4s, v8.4s, v16.s[1]
  ldr d2, [x9, #480]
  sub v31.4s, v26.4s, v7.4s
  ldr d1, [x9, #184]
  ldr d5, [x9, #24]
  shl v23.4s, v6.4s, #10
  add v20.4s, v26.4s, v7.4s
  ldp q28, q19, [x7, #512]
  sqrdmulh v7.4s, v21.4s, v2.s[1]
  mul v29.4s, v21.4s, v2.s[0]
  mls v29.4s, v7.4s, v0.4s
  sqrdmulh v30.4s, v31.4s, v1.s[1]
  sqrdmulh v26.4s, v22.4s, v18.s[1]
  shl v3.4s, v26.4s, #13
  mul v6.4s, v28.4s, v17.s[0]
  mul v7.4s, v8.4s, v16.s[0]
  sub v16.4s, v7.4s, v4.4s
  shl v21.4s, v4.4s, #13
  ldr d8, [x9, #160]
  sqrdmulh v4.4s, v28.4s, v17.s[1]
  sub v9.4s, v9.4s, v23.4s
  sub v2.4s, v24.4s, v9.4s
  mul v28.4s, v31.4s, v1.s[0]
  mul v22.4s, v22.4s, v18.s[0]
  ldr d1, [x9, #16]
  add v31.4s, v24.4s, v9.4s
  sqrdmulh v23.4s, v31.4s, v1.s[1]
  shl v7.4s, v23.4s, #13
  sub v24.4s, v22.4s, v26.4s
  mul v17.4s, v19.4s, v8.s[0]
  mul v31.4s, v31.4s, v1.s[0]
  sqrdmulh v1.4s, v2.4s, v5.s[1]
  mls v6.4s, v4.4s, v0.4s
  shl v22.4s, v7.4s, #10
  sub v4.4s, v31.4s, v23.4s
  mul v26.4s, v20.4s, v25.s[0]
  mul v9.4s, v2.4s, v5.s[0]
  sub v31.4s, v28.4s, v30.4s
  sqrdmulh v25.4s, v20.4s, v25.s[1]
  shl v20.4s, v30.4s, #13
  mls v26.4s, v25.4s, v0.4s
  add v23.4s, v4.4s, v7.4s
  add v2.4s, v24.4s, v3.4s
  sqrdmulh v8.4s, v19.4s, v8.s[1]
  mls v17.4s, v8.4s, v0.4s
  ldp q5, q28, [x7, #288]
  ldr d24, [x9, #336]
  shl v25.4s, v21.4s, #10
  add v16.4s, v16.4s, v21.4s
  sub v19.4s, v16.4s, v25.4s
  add v21.4s, v5.4s, v19.4s
  shl v16.4s, v3.4s, #10
  mls v9.4s, v1.4s, v0.4s
  ldp q30, q4, [x7]
  sub v1.4s, v28.4s, v27.4s
  add v7.4s, v30.4s, v6.4s
  sub v23.4s, v23.4s, v22.4s
  sub v6.4s, v30.4s, v6.4s
  add v3.4s, v7.4s, v23.4s
  sub v16.4s, v2.4s, v16.4s
  sub v18.4s, v5.4s, v19.4s
  add v19.4s, v6.4s, v9.4s
  sub v5.4s, v6.4s, v9.4s
  sub v9.4s, v4.4s, v17.4s
  shl v8.4s, v20.4s, #10
  add v2.4s, v4.4s, v17.4s
  add v17.4s, v31.4s, v20.4s
  sub v20.4s, v17.4s, v8.4s
  ldr d30, [x9, #344]
  mul v25.4s, v21.4s, v24.s[0]
  add v27.4s, v28.4s, v27.4s
  ldp q17, q22, [x7, #32]
  sub v31.4s, v22.4s, v29.4s
  add v22.4s, v22.4s, v29.4s
  sqrdmulh v6.4s, v21.4s, v24.s[1]
  sub v21.4s, v7.4s, v23.4s
  trn2 v29.2d, v3.2d, v21.2d
  ldr d4, [x9, #504]
  mul v7.4s, v1.4s, v4.s[0]
  add v24.4s, v2.4s, v26.4s
  trn1 v23.2d, v19.2d, v5.2d
  trn2 v5.2d, v19.2d, v5.2d
  mul v8.4s, v18.4s, v30.s[0]
  add v19.4s, v17.4s, v16.4s
  mls v25.4s, v6.4s, v0.4s
  sqrdmulh v18.4s, v18.4s, v30.s[1]
  sub v30.4s, v8.4s, v18.4s
  sub v28.4s, v17.4s, v16.4s
  shl v16.4s, v18.4s, #13
  trn1 v18.2d, v3.2d, v21.2d
  add v21.4s, v9.4s, v20.4s
  ldp q3, q17, [x9, #32]
  add v30.4s, v30.4s, v16.4s
  mul v6.4s, v29.4s, v3.4s
  sqrdmulh v3.4s, v1.4s, v4.s[1]
  sqrdmulh v4.4s, v29.4s, v17.4s
  sub v26.4s, v2.4s, v26.4s
  mls v6.4s, v4.4s, v0.4s
  trn1 v2.2d, v24.2d, v26.2d
  trn2 v4.2d, v24.2d, v26.2d
  shl v29.4s, v16.4s, #10
  sub v16.4s, v7.4s, v3.4s
  sub v17.4s, v9.4s, v20.4s
  ldr d20, [x9, #496]
  sub v7.4s, v19.4s, v25.4s
  add v8.4s, v19.4s, v25.4s
  ldp q25, q9, [x9, #64]
  sub v29.4s, v30.4s, v29.4s
  mul v1.4s, v27.4s, v20.s[0]
  sqrdmulh v9.4s, v5.4s, v9.4s
  sub v26.4s, v28.4s, v29.4s
  add v30.4s, v28.4s, v29.4s
  mul v25.4s, v5.4s, v25.4s
  trn2 v5.2d, v8.2d, v7.2d
  shl v29.4s, v3.4s, #13
  trn1 v8.2d, v8.2d, v7.2d
  sqrdmulh v24.4s, v27.4s, v20.s[1]
  add v28.4s, v18.4s, v6.4s
  sub v27.4s, v18.4s, v6.4s
  trn1 v6.2d, v30.2d, v26.2d
  mls v1.4s, v24.4s, v0.4s
  ldp q20, q19, [x9, #224]
  add v16.4s, v16.4s, v29.4s
  shl v24.4s, v29.4s, #10
  trn2 v18.2d, v21.2d, v17.2d
  sqrdmulh v19.4s, v18.4s, v19.4s
  mul v3.4s, v18.4s, v20.4s
  sub v7.4s, v25.4s, v9.4s
  sub v25.4s, v16.4s, v24.4s
  shl v9.4s, v9.4s, #13
  ldp q29, q20, [x9, #192]
  add v7.4s, v7.4s, v9.4s
  shl v9.4s, v9.4s, #10
  trn1 v21.2d, v21.2d, v17.2d
  sqrdmulh v20.4s, v4.4s, v20.4s
  mul v18.4s, v4.4s, v29.4s
  sub v4.4s, v22.4s, v1.4s
  ldp q29, q16, [x9, #352]
  trn2 v24.2d, v30.2d, v26.2d
  add v26.4s, v22.4s, v1.4s
  sqrdmulh v16.4s, v5.4s, v16.4s
  sub v17.4s, v7.4s, v9.4s
  add v22.4s, v23.4s, v17.4s
  mls v18.4s, v20.4s, v0.4s
  mul v5.4s, v5.4s, v29.4s
  sub v20.4s, v23.4s, v17.4s
  mls v3.4s, v19.4s, v0.4s
  trn1 v29.4s, v28.4s, v27.4s
  ldp q7, q30, [x9, #512]
  sub v9.4s, v5.4s, v16.4s
  sub v1.4s, v31.4s, v25.4s
  add v19.4s, v31.4s, v25.4s
  trn1 v31.2d, v26.2d, v4.2d
  trn2 v5.2d, v26.2d, v4.2d
  sqrdmulh v25.4s, v5.4s, v30.4s
  sub v4.4s, v21.4s, v3.4s
  trn1 v17.2d, v19.2d, v1.2d
  ldp q23, q26, [x9, #384]
  mul v23.4s, v24.4s, v23.4s
  add v30.4s, v2.4s, v18.4s
  sub v2.4s, v2.4s, v18.4s
  mul v7.4s, v5.4s, v7.4s
  sqrdmulh v18.4s, v24.4s, v26.4s
  mls v23.4s, v18.4s, v0.4s
  trn2 v18.4s, v28.4s, v27.4s
  trn1 v26.4s, v22.4s, v20.4s
  trn2 v28.2d, v19.2d, v1.2d
  trn2 v22.4s, v22.4s, v20.4s
  sub v7.4s, v7.4s, v25.4s
  shl v5.4s, v25.4s, #13
  ldp q19, q20, [x9, #96]
  ldp q24, q1, [x9, #544]
  mul v25.4s, v18.4s, v19.4s
  shl v16.4s, v16.4s, #13
  add v27.4s, v9.4s, v16.4s
  add v21.4s, v21.4s, v3.4s
  shl v3.4s, v16.4s, #10
  trn1 v19.4s, v21.4s, v4.4s
  trn2 v4.4s, v21.4s, v4.4s
  sqrdmulh v20.4s, v18.4s, v20.4s
  sub v21.4s, v25.4s, v20.4s
  add v25.4s, v7.4s, v5.4s
  mul v24.4s, v28.4s, v24.4s
  sub v18.4s, v27.4s, v3.4s
  sqrdmulh v9.4s, v28.4s, v1.4s
  sub v1.4s, v8.4s, v18.4s
  shl v28.4s, v5.4s, #10
  add v3.4s, v8.4s, v18.4s
  mls v24.4s, v9.4s, v0.4s
  sub v16.4s, v25.4s, v28.4s
  add x7, x7, #64
  shl v8.4s, v20.4s, #13
  ldp q25, q5, [x9, #128]
  trn1 v7.4s, v3.4s, v1.4s
  trn2 v18.4s, v30.4s, v2.4s
  trn2 v9.4s, v3.4s, v1.4s
  trn1 v1.4s, v30.4s, v2.4s
  mul v30.4s, v22.4s, v25.4s
  ldp q25, q28, [x9, #256]
  sqrdmulh v5.4s, v22.4s, v5.4s
  mls v30.4s, v5.4s, v0.4s
  add v22.4s, v6.4s, v23.4s
  sub v27.4s, v6.4s, v23.4s
  trn1 v3.4s, v22.4s, v27.4s
  add v20.4s, v21.4s, v8.4s
  mul v21.4s, v18.4s, v25.4s
  sqrdmulh v5.4s, v18.4s, v28.4s
  sub v18.4s, v17.4s, v24.4s
  sub v28.4s, v31.4s, v16.4s
  add v25.4s, v17.4s, v24.4s
  add v17.4s, v31.4s, v16.4s
  shl v6.4s, v8.4s, #10
  sub v6.4s, v20.4s, v6.4s
  ldp q2, q24, [x9, #288]
  mul v2.4s, v4.4s, v2.4s
  sqrdmulh v24.4s, v4.4s, v24.4s
  ldp q23, q16, [x9, #416]
  mul v31.4s, v9.4s, v23.4s
  sqrdmulh v4.4s, v9.4s, v16.4s
  trn2 v9.4s, v25.4s, v18.4s
  trn2 v23.4s, v22.4s, v27.4s
  add v20.4s, v29.4s, v6.4s
  sub v22.4s, v21.4s, v5.4s
  sub v21.4s, v29.4s, v6.4s
  st2 {v20.4s, v21.4s}, [x6], #32
  trn1 v21.4s, v17.4s, v28.4s
  trn2 v16.4s, v17.4s, v28.4s
  sub v31.4s, v31.4s, v4.4s
  ldp q6, q27, [x9, #448]
  sqrdmulh v29.4s, v23.4s, v27.4s
  ldp q8, q28, [x9, #576]
  mul v17.4s, v16.4s, v8.4s
  mls v2.4s, v24.4s, v0.4s
  mul v6.4s, v23.4s, v6.4s
  add v23.4s, v26.4s, v30.4s
  sub v24.4s, v26.4s, v30.4s
  st2 {v23.4s, v24.4s}, [x6], #32
  shl v26.4s, v5.4s, #13
  add v23.4s, v22.4s, v26.4s
  shl v8.4s, v26.4s, #10
  sub v8.4s, v23.4s, v8.4s
  mls v6.4s, v29.4s, v0.4s
  sqrdmulh v30.4s, v16.4s, v28.4s
  add v23.4s, v1.4s, v8.4s
  sub v24.4s, v1.4s, v8.4s
  ldp q5, q20, [x9, #608]
  add x9, x9, #640
  trn1 v8.4s, v25.4s, v18.4s
  mul v27.4s, v9.4s, v5.4s
  st2 {v23.4s, v24.4s}, [x6], #32
  shl v29.4s, v4.4s, #13
  add v5.4s, v31.4s, v29.4s
  add v28.4s, v19.4s, v2.4s
  mls v17.4s, v30.4s, v0.4s
  shl v31.4s, v29.4s, #10
  sub v29.4s, v19.4s, v2.4s
  st2 {v28.4s, v29.4s}, [x6], #32
  sqrdmulh v29.4s, v9.4s, v20.4s
  sub v26.4s, v21.4s, v17.4s
  sub v16.4s, v5.4s, v31.4s
  sub v2.4s, v7.4s, v16.4s
  add v1.4s, v7.4s, v16.4s
  st2 {v1.4s, v2.4s}, [x6], #32
  shl v5.4s, v29.4s, #13
  add v25.4s, v21.4s, v17.4s
  sub v23.4s, v3.4s, v6.4s
  add v22.4s, v3.4s, v6.4s
  st2 {v22.4s, v23.4s}, [x6], #32
  sub v31.4s, v27.4s, v29.4s
  add v2.4s, v31.4s, v5.4s
  st2 {v25.4s, v26.4s}, [x6], #32
  shl v29.4s, v5.4s, #10
  sub v7.4s, v2.4s, v29.4s
  add v16.4s, v8.4s, v7.4s
  sub v17.4s, v8.4s, v7.4s
  st2 {v16.4s, v17.4s}, [x6], #32
  subs x10, x10, #1
  b.ne Lfastpq_dsa_forward_tail_neon_loop1
  ret
FASTP_END fastpq_dsa_forward_tail_neon

FASTP_TEXT fastpq_dsa_forward_tail_with_neon
/* The NTT layers on b3..b0, from the 1024 bytes at x7 to the hat at x6. Each layer adds at most 0.51 q. Each loop iteration has 3 rounds of the job. */
  .p2align 6
FASTP_STATIC fastpq_dsa_forward_tail_with_neon
  movz w28, #57345
  movk w28, #127, lsl #16
  dup v0.4s, w28
  FASTP_ADR x9, Ldsa_neon_tail
  movz x10, #4
  .p2align 4
Lfastpq_dsa_forward_tail_with_neon_loop1:
  ldp q3, q21, [x7, #512]
  ldr x8, [x19, #352]
  ldr x5, [x19, #256]
  ldr d25, [x9]
  ldr d16, [x9]
  mul v29.4s, v3.4s, v16.s[0]
  ldr x16, [x19, #304]
  eor x12, x22, x24, ror #63
  ldp q18, q20, [x7, #768]
  sqrdmulh v10.4s, v18.4s, v25.s[1]
  ldr x4, [x19, #400]
  eor x15, x25, x22, ror #63
  eor x14, x24, x26, ror #63
  mul v30.4s, v18.4s, v25.s[0]
  eor x8, x14, x8, ror #37
  eor x13, x23, x25, ror #63
  eor x16, x13, x16, ror #46
  eor x11, x26, x23, ror #63
  bic x29, x8, x16, ror #42
  sub v4.4s, v30.4s, v10.4s
  eor x4, x15, x4, ror #9
  eor x17, x12, x5, ror #19
  ldr x27, [x19, #208]
  eor x28, x11, x27
  bic x27, x16, x17, ror #63
  ldr d26, [x9, #320]
  ldp q27, q12, [x7, #544]
  mul v8.4s, v27.4s, v26.s[0]
  bic x5, x17, x28, ror #44
  eor x27, x28, x27, ror #21
  sqrdmulh v24.4s, v3.4s, v16.s[1]
  eor x29, x29, x17, ror #41
  bic x17, x28, x4, ror #50
  ldr x28, [x21]
  eor x27, x27, x28
  bic x28, x4, x8, ror #57
  eor x28, x28, x16, ror #35
  ldr d5, [x9, #320]
  ldr d25, [x9, #160]
  ldr x16, [x19, #232]
  eor x4, x5, x4, ror #30
  ror x26, x4, #20
  eor x5, x17, x8, ror #43
  sqrdmulh v22.4s, v27.4s, v26.s[1]
  mov x25, x5
  mls v29.4s, v24.4s, v0.4s
  ldr x8, [x19, #336]
  ldp q26, q31, [x7, #800]
  sub v7.4s, v8.4s, v22.4s
  shl v18.4s, v10.4s, #13
  add v10.4s, v4.4s, v18.4s
  str x4, [x20, #32]
  shl v30.4s, v18.4s, #10
  mul v4.4s, v21.4s, v25.s[0]
  ldr x4, [x19, #280]
  ror x23, x29, #43
  mov x22, x27
  sqrdmulh v17.4s, v21.4s, v25.s[1]
  eor x17, x14, x16
  ldr d11, [x9, #160]
  stp x28, x5, [x20, #16]
  ldr x5, [x19, #288]
  ror x24, x28, #50
  ldp q6, q2, [x7]
  add v1.4s, v6.4s, v29.4s
  stp x27, x29, [x20]
  sub v10.4s, v10.4s, v30.4s
  mul v16.4s, v20.4s, v11.s[0]
  eor x16, x11, x5, ror #39
  ldr d27, [x9, #16]
  eor x4, x15, x4, ror #44
  ldr x5, [x19, #384]
  bic x27, x16, x4, ror #47
  ldp q23, q9, [x7, #256]
  sub v30.4s, v23.4s, v10.4s
  mul v18.4s, v26.4s, v5.s[0]
  eor x5, x13, x5, ror #62
  bic x29, x17, x5, ror #31
  eor x8, x12, x8, ror #49
  bic x28, x8, x16, ror #42
  mls v4.4s, v17.4s, v0.4s
  eor x28, x28, x4, ror #25
  add v23.4s, v23.4s, v10.4s
  eor x29, x29, x8, ror #47
  bic x4, x4, x17, ror #56
  bic x8, x5, x8, ror #16
  eor x27, x27, x17, ror #39
  eor x16, x8, x16, ror #58
  ldr d17, [x9, #24]
  eor x22, x22, x27, ror #61
  stp x27, x28, [x20, #40]
  eor x24, x24, x16, ror #3
  shl v22.4s, v22.4s, #13
  eor x23, x23, x28, ror #19
  add v3.4s, v7.4s, v22.4s
  sqrdmulh v21.4s, v23.4s, v27.s[1]
  sub v24.4s, v2.4s, v4.4s
  ldr x17, [x19, #216]
  eor x25, x25, x29, ror #36
  ldr x8, [x19, #360]
  ldr x28, [x19, #264]
  stp x16, x29, [x20, #56]
  eor x8, x15, x8, ror #28
  eor x27, x4, x5, ror #23
  eor x17, x12, x17, ror #43
  str x27, [x20, #72]
  eor x5, x13, x28, ror #3
  ldr d19, [x9, #480]
  ldr x4, [x19, #312]
  eor x16, x14, x4, ror #63
  bic x29, x8, x16, ror #47
  eor x29, x29, x5, ror #2
  shl v25.4s, v22.4s, #10
  sqrdmulh v20.4s, v20.4s, v11.s[1]
  mls v16.4s, v20.4s, v0.4s
  ldr d8, [x9, #480]
  eor x23, x23, x29, ror #56
  eor x26, x26, x27, ror #44
  sqrdmulh v26.4s, v26.4s, v5.s[1]
  shl v5.4s, v26.4s, #13
  sub v22.4s, v3.4s, v25.4s
  sqrdmulh v11.4s, v31.4s, v8.s[1]
  ldr x27, [x19, #368]
  shl v25.4s, v21.4s, #13
  mul v10.4s, v31.4s, v8.s[0]
  bic x4, x16, x5, ror #19
  bic x28, x5, x17, ror #5
  eor x4, x4, x17, ror #24
  eor x27, x11, x27, ror #25
  stp x4, x29, [x20, #80]
  eor x5, x28, x27, ror #52
  eor x22, x22, x4, ror #39
  mul v23.4s, v23.4s, v27.s[0]
  bic x28, x17, x27, ror #47
  ldr x17, [x19, #392]
  ldr x29, [x19, #296]
  str x5, [x20, #112]
  bic x27, x27, x8, ror #10
  sqrdmulh v28.4s, v12.4s, v19.s[1]
  ldr d7, [x9, #184]
  sqrdmulh v31.4s, v30.4s, v17.s[1]
  sub v26.4s, v18.4s, v26.4s
  add v2.4s, v2.4s, v4.4s
  sub v27.4s, v23.4s, v21.4s
  sub v3.4s, v6.4s, v29.4s
  ldr x4, [x19, #248]
  eor x28, x28, x8, ror #57
  eor x27, x27, x16, ror #57
  eor x24, x24, x27, ror #46
  ldr x8, [x19, #344]
  eor x16, x12, x29, ror #56
  add v23.4s, v27.4s, v25.4s
  mul v27.4s, v12.4s, v19.s[0]
  add v20.4s, v9.4s, v16.4s
  stp x27, x28, [x20, #96]
  eor x4, x11, x4, ror #61
  mul v4.4s, v30.4s, v17.s[0]
  eor x26, x26, x5, ror #58
  mls v4.4s, v31.4s, v0.4s
  eor x5, x14, x17, ror #2
  eor x8, x13, x8, ror #8
  eor x25, x25, x28, ror #63
  bic x17, x8, x16, ror #5
  eor x29, x17, x4, ror #43
  bic x28, x16, x4, ror #38
  ldr x17, [x19, #240]
  eor x27, x15, x17, ror #20
  eor x28, x28, x27, ror #47
  ldr d18, [x9, #176]
  shl v6.4s, v5.4s, #10
  bic x4, x4, x27, ror #9
  bic x17, x27, x5, ror #35
  eor x17, x17, x8, ror #12
  bic x8, x5, x8, ror #41
  shl v25.4s, v25.4s, #10
  add v31.4s, v26.4s, v5.4s
  eor x23, x23, x29, ror #49
  mls v27.4s, v28.4s, v0.4s
  stp x28, x29, [x20, #120]
  ldp q29, q26, [x7, #32]
  add v17.4s, v29.4s, v22.4s
  eor x22, x22, x28, ror #54
  sub v19.4s, v9.4s, v16.4s
  eor x29, x8, x16, ror #46
  stp x29, x17, [x20, #136]
  ldr x16, [x19, #320]
  sub v28.4s, v29.4s, v22.4s
  ldr x28, [x19, #224]
  sub v9.4s, v23.4s, v25.4s
  sub v8.4s, v1.4s, v9.4s
  add v23.4s, v1.4s, v9.4s
  ldr x8, [x19, #328]
  eor x11, x11, x8, ror #54
  ldp q16, q25, [x7, #288]
  sub v31.4s, v31.4s, v6.4s
  ldr x27, [x19, #376]
  mls v10.4s, v11.4s, v0.4s
  eor x25, x25, x17, ror #37
  mul v11.4s, v20.4s, v18.s[0]
  eor x8, x15, x16, ror #58
  eor x4, x4, x5, ror #44
  eor x5, x12, x27, ror #23
  ldr x12, [x20, #96]
  sqrdmulh v5.4s, v20.4s, v18.s[1]
  ldr d18, [x9, #344]
  mls v11.4s, v5.4s, v0.4s
  ldr x16, [x19, #272]
  eor x16, x14, x16, ror #36
  mul v21.4s, v19.4s, v7.s[0]
  add v22.4s, v26.4s, v27.4s
  add v29.4s, v16.4s, v31.4s
  eor x13, x13, x28, ror #50
  bic x15, x13, x5, ror #60
  eor x24, x24, x29, ror #8
  eor x28, x15, x11, ror #21
  bic x27, x8, x16, ror #48
  bic x17, x11, x8, ror #2
  eor x26, x26, x4, ror #28
  sub v6.4s, v16.4s, v31.4s
  bic x14, x16, x13, ror #57
  sub v31.4s, v26.4s, v27.4s
  add v30.4s, v3.4s, v4.4s
  sqrdmulh v26.4s, v6.4s, v18.s[1]
  ldr d12, [x9, #504]
  bic x15, x5, x11, ror #25
  sqrdmulh v5.4s, v19.4s, v7.s[1]
  sub v1.4s, v21.4s, v5.4s
  eor x8, x15, x8, ror #27
  eor x11, x17, x16, ror #50
  eor x29, x14, x5, ror #53
  ldr x5, [x20, #144]
  eor x26, x26, x29, ror #9
  shl v5.4s, v5.4s, #13
  shl v19.4s, v5.4s, #10
  trn2 v21.2d, v23.2d, v8.2d
  sub v4.4s, v3.4s, v4.4s
  eor x15, x27, x13, ror #41
  sub v20.4s, v25.4s, v10.4s
  add v27.4s, v25.4s, v10.4s
  add v10.4s, v1.4s, v5.4s
  trn1 v3.2d, v23.2d, v8.2d
  eor x22, x22, x15, ror #25
  ldr d1, [x9, #496]
  ldp q25, q9, [x9, #32]
  eor x24, x24, x8, ror #62
  eor x14, x24, x26, ror #63
  trn2 v5.2d, v30.2d, v4.2d
  stp x15, x11, [x20, #160]
  str x4, [x20, #152]
  eor x25, x25, x28, ror #2
  eor x27, x23, x11, ror #23
  ldr x16, [x20]
  add v16.4s, v2.4s, v11.4s
  trn1 v8.2d, v30.2d, v4.2d
  sqrdmulh v30.4s, v20.4s, v12.s[1]
  mul v4.4s, v6.4s, v18.s[0]
  ldr d23, [x9, #336]
  eor x11, x22, x24, ror #63
  sqrdmulh v18.4s, v29.4s, v23.s[1]
  eor x13, x27, x25, ror #63
  mul v6.4s, v20.4s, v12.s[0]
  eor x15, x26, x27, ror #63
  ldr x27, [x20, #48]
  eor x17, x15, x16
  eor x4, x14, x5, ror #37
  stp x8, x28, [x20, #176]
  eor x12, x13, x12, ror #46
  bic x28, x4, x12, ror #42
  sub v7.4s, v4.4s, v26.4s
  ldr x16, [x21, #8]
  str x29, [x20, #192]
  eor x5, x11, x27, ror #19
  bic x29, x12, x5, ror #63
  ldr x27, [x20, #192]
  eor x29, x17, x29, ror #21
  mul v4.4s, v29.4s, v23.s[0]
  eor x28, x28, x5, ror #41
  sub v29.4s, v10.4s, v19.4s
  sub v12.4s, v2.4s, v11.4s
  sqrdmulh v20.4s, v27.4s, v1.s[1]
  ror x23, x28, #43
  trn2 v19.2d, v16.2d, v12.2d
  mul v1.4s, v27.4s, v1.s[0]
  trn1 v2.2d, v16.2d, v12.2d
  ldp q23, q10, [x9, #64]
  add v27.4s, v24.4s, v29.4s
  sqrdmulh v9.4s, v21.4s, v9.4s
  eor x29, x29, x16
  eor x16, x25, x22, ror #63
  mov x22, x29
  ldr x8, [x20, #24]
  bic x5, x5, x17, ror #44
  eor x27, x16, x27, ror #9
  bic x17, x17, x27, ror #50
  stp x29, x28, [x19, #208]
  eor x29, x17, x4, ror #43
  shl v16.4s, v26.4s, #13
  mov x25, x29
  bic x28, x27, x4, ror #57
  shl v26.4s, v30.4s, #13
  eor x5, x5, x27, ror #30
  ldr x27, [x20, #80]
  eor x28, x28, x12, ror #35
  add v7.4s, v7.4s, v16.4s
  str x5, [x19, #240]
  sub v11.4s, v6.4s, v30.4s
  ldr x17, [x20, #128]
  stp x28, x29, [x19, #224]
  mls v4.4s, v18.4s, v0.4s
  ldr x4, [x20, #176]
  sub v6.4s, v17.4s, v4.4s
  add v17.4s, v17.4s, v4.4s
  mul v12.4s, v21.4s, v25.4s
  eor x29, x11, x17, ror #49
  shl v25.4s, v16.4s, #10
  eor x8, x14, x8
  sub v4.4s, v7.4s, v25.4s
  ror x24, x28, #50
  eor x12, x13, x4, ror #62
  bic x4, x8, x12, ror #31
  ldr x17, [x20, #72]
  ror x26, x5, #20
  eor x4, x4, x29, ror #47
  sqrdmulh v10.4s, v5.4s, v10.4s
  sub v29.4s, v24.4s, v29.4s
  eor x25, x25, x4, ror #36
  eor x27, x15, x27, ror #39
  bic x5, x29, x27, ror #42
  shl v30.4s, v26.4s, #10
  eor x17, x16, x17, ror #44
  eor x28, x5, x17, ror #25
  bic x29, x12, x29, ror #16
  eor x29, x29, x27, ror #58
  bic x27, x27, x17, ror #47
  bic x5, x17, x8, ror #56
  trn1 v21.2d, v27.2d, v29.2d
  eor x17, x5, x12, ror #23
  mls v12.4s, v9.4s, v0.4s
  ldr x5, [x20, #160]
  add v7.4s, v3.4s, v12.4s
  eor x5, x15, x5, ror #25
  ldr x12, [x20, #104]
  trn2 v18.2d, v27.2d, v29.2d
  mls v1.4s, v20.4s, v0.4s
  trn2 v16.2d, v17.2d, v6.2d
  eor x27, x27, x8, ror #39
  trn1 v25.2d, v17.2d, v6.2d
  ldr x8, [x20, #8]
  stp x29, x4, [x19, #264]
  add v20.4s, v22.4s, v1.4s
  eor x23, x23, x28, ror #19
  eor x26, x26, x17, ror #44
  eor x8, x11, x8, ror #43
  mul v9.4s, v5.4s, v23.4s
  eor x24, x24, x29, ror #3
  sub v24.4s, v9.4s, v10.4s
  ldr x29, [x20, #56]
  ldp q23, q5, [x9, #192]
  eor x22, x22, x27, ror #61
  ldr x4, [x20, #152]
  eor x4, x16, x4, ror #28
  str x17, [x19, #280]
  eor x17, x13, x29, ror #3
  eor x12, x14, x12, ror #63
  bic x29, x12, x17, ror #19
  stp x27, x28, [x19, #248]
  eor x27, x29, x8, ror #24
  sub v27.4s, v22.4s, v1.4s
  eor x22, x22, x27, ror #39
  ldp q29, q9, [x9, #224]
  bic x29, x5, x4, ror #10
  bic x28, x4, x12, ror #47
  eor x28, x28, x17, ror #2
  add v26.4s, v11.4s, v26.4s
  bic x17, x17, x8, ror #5
  eor x29, x29, x12, ror #57
  sub v26.4s, v26.4s, v30.4s
  add v17.4s, v28.4s, v4.4s
  sub v1.4s, v3.4s, v12.4s
  mul v3.4s, v18.4s, v29.4s
  trn1 v29.4s, v7.4s, v1.4s
  eor x17, x17, x5, ror #52
  sub v4.4s, v28.4s, v4.4s
  str x17, [x19, #320]
  eor x23, x23, x28, ror #56
  stp x27, x28, [x19, #288]
  bic x28, x8, x5, ror #47
  sqrdmulh v12.4s, v19.4s, v5.4s
  ldr x8, [x20, #184]
  ldr x12, [x20, #136]
  eor x27, x28, x4, ror #57
  ldr x28, [x20, #88]
  stp x29, x27, [x19, #304]
  ldr x5, [x20, #40]
  eor x4, x13, x12, ror #8
  eor x12, x11, x28, ror #56
  bic x28, x4, x12, ror #5
  shl v10.4s, v10.4s, #13
  eor x24, x24, x29, ror #46
  eor x26, x26, x17, ror #58
  eor x17, x14, x8, ror #2
  ldr x8, [x20, #32]
  add v24.4s, v24.4s, v10.4s
  eor x29, x15, x5, ror #61
  eor x28, x28, x29, ror #43
  eor x8, x16, x8, ror #20
  bic x5, x29, x8, ror #9
  eor x5, x5, x17, ror #44
  bic x29, x12, x29, ror #38
  eor x29, x29, x8, ror #47
  stp x29, x28, [x19, #328]
  sub v11.4s, v31.4s, v26.4s
  trn2 v1.4s, v7.4s, v1.4s
  eor x23, x23, x28, ror #49
  bic x28, x17, x4, ror #41
  ldp q5, q30, [x9, #384]
  bic x17, x8, x17, ror #35
  eor x22, x22, x29, ror #54
  eor x29, x17, x4, ror #12
  trn1 v6.2d, v17.2d, v4.2d
  trn2 v22.2d, v17.2d, v4.2d
  ldr x17, [x20, #16]
  sqrdmulh v4.4s, v22.4s, v30.4s
  mul v28.4s, v19.4s, v23.4s
  mul v23.4s, v22.4s, v5.4s
  eor x27, x25, x27, ror #63
  shl v30.4s, v10.4s, #10
  mls v23.4s, v4.4s, v0.4s
  sqrdmulh v7.4s, v18.4s, v9.4s
  ldp q10, q22, [x9, #512]
  eor x8, x13, x17, ror #50
  mls v3.4s, v7.4s, v0.4s
  mls v28.4s, v12.4s, v0.4s
  add v19.4s, v2.4s, v28.4s
  eor x25, x27, x29, ror #37
  ldp q17, q18, [x9, #352]
  trn2 v12.2d, v20.2d, v27.2d
  sqrdmulh v5.4s, v12.4s, v22.4s
  sqrdmulh v4.4s, v16.4s, v18.4s
  ldp q22, q9, [x9, #544]
  ldr x27, [x20, #64]
  add v26.4s, v31.4s, v26.4s
  eor x4, x28, x12, ror #46
  ldr x13, [x20, #120]
  sub v2.4s, v2.4s, v28.4s
  eor x28, x15, x13, ror #54
  sub v30.4s, v24.4s, v30.4s
  ldr x15, [x20, #112]
  mul v28.4s, v12.4s, v10.4s
  ldp q18, q10, [x9, #96]
  eor x26, x26, x5, ror #28
  add v24.4s, v8.4s, v30.4s
  eor x12, x16, x15, ror #58
  sub v8.4s, v8.4s, v30.4s
  ldr x15, [x20, #168]
  str x5, [x19, #360]
  eor x13, x14, x27, ror #36
  eor x11, x11, x15, ror #23
  bic x5, x13, x8, ror #57
  mul v12.4s, v16.4s, v17.4s
  eor x5, x5, x11, ror #53
  bic x27, x8, x11, ror #60
  eor x26, x26, x5, ror #9
  bic x17, x12, x13, ror #48
  bic x15, x28, x12, ror #2
  eor x14, x15, x13, ror #50
  bic x16, x11, x28, ror #25
  sqrdmulh v10.4s, v1.4s, v10.4s
  shl v16.4s, v4.4s, #13
  eor x13, x16, x12, ror #27
  eor x28, x27, x28, ror #21
  eor x23, x23, x14, ror #23
  eor x27, x17, x8, ror #41
  mul v18.4s, v1.4s, v18.4s
  trn2 v1.2d, v26.2d, v11.2d
  str x5, [x19, #400]
  ldr x8, [x19, #400]
  ldr x11, [x19, #304]
  stp x27, x14, [x19, #368]
  trn1 v31.2d, v20.2d, v27.2d
  stp x13, x28, [x19, #384]
  stp x4, x29, [x19, #344]
  trn1 v17.2d, v26.2d, v11.2d
  trn2 v7.4s, v24.4s, v8.4s
  ldr x29, [x21, #16]
  eor x14, x24, x4, ror #8
  sub v20.4s, v12.4s, v4.4s
  add v4.4s, v20.4s, v16.4s
  eor x25, x25, x28, ror #2
  eor x12, x23, x25, ror #63
  add v20.4s, v21.4s, v3.4s
  sub v21.4s, v21.4s, v3.4s
  ldp q30, q3, [x9, #128]
  shl v27.4s, v16.4s, #10
  trn2 v11.4s, v20.4s, v21.4s
  sub v28.4s, v28.4s, v5.4s
  trn1 v26.4s, v24.4s, v8.4s
  mul v24.4s, v1.4s, v22.4s
  mul v12.4s, v7.4s, v30.4s
  sub v22.4s, v4.4s, v27.4s
  ldr x15, [x19, #256]
  sqrdmulh v1.4s, v1.4s, v9.4s
  mls v24.4s, v1.4s, v0.4s
  trn1 v4.4s, v20.4s, v21.4s
  eor x22, x22, x27, ror #25
  eor x24, x14, x13, ror #62
  ldp q20, q16, [x9, #288]
  ldr x5, [x19, #352]
  eor x13, x22, x24, ror #63
  eor x11, x12, x11, ror #46
  eor x27, x13, x15, ror #19
  sub v30.4s, v6.4s, v23.4s
  ldr x16, [x19, #208]
  trn2 v9.4s, v19.4s, v2.4s
  trn1 v1.4s, v19.4s, v2.4s
  eor x4, x26, x23, ror #63
  bic x17, x11, x27, ror #63
  eor x14, x24, x26, ror #63
  eor x16, x4, x16
  eor x17, x16, x17, ror #21
  eor x15, x25, x22, ror #63
  eor x5, x14, x5, ror #37
  eor x28, x15, x8, ror #9
  bic x8, x5, x11, ror #42
  eor x8, x8, x27, ror #41
  eor x17, x17, x29
  sqrdmulh v21.4s, v7.4s, v3.4s
  add v7.4s, v25.4s, v22.4s
  ldp q3, q8, [x9, #256]
  mul v20.4s, v11.4s, v20.4s
  mov x22, x17
  stp x17, x8, [x20]
  add v19.4s, v6.4s, v23.4s
  bic x29, x27, x16, ror #44
  sqrdmulh v23.4s, v9.4s, v8.4s
  bic x17, x28, x5, ror #57
  shl v27.4s, v5.4s, #13
  eor x11, x17, x11, ror #35
  add v5.4s, v17.4s, v24.4s
  bic x27, x16, x28, ror #50
  ldr x16, [x19, #336]
  eor x27, x27, x5, ror #43
  sqrdmulh v6.4s, v11.4s, v16.4s
  stp x11, x27, [x20, #16]
  add v11.4s, v28.4s, v27.4s
  sub v8.4s, v25.4s, v22.4s
  mul v22.4s, v9.4s, v3.4s
  trn1 v16.4s, v7.4s, v8.4s
  ror x24, x11, #50
  eor x29, x29, x28, ror #30
  ldr x28, [x19, #384]
  eor x28, x12, x28, ror #62
  trn2 v8.4s, v7.4s, v8.4s
  ror x23, x8, #43
  mov x25, x27
  ror x26, x29, #20
  shl v2.4s, v27.4s, #10
  eor x5, x13, x16, ror #49
  ldr x11, [x19, #288]
  eor x11, x4, x11, ror #39
  ldr x8, [x19, #232]
  sub v3.4s, v18.4s, v10.4s
  ldp q28, q9, [x9, #416]
  ldr x17, [x19, #280]
  eor x17, x15, x17, ror #44
  str x29, [x20, #32]
  sqrdmulh v25.4s, v8.4s, v9.4s
  bic x27, x28, x5, ror #16
  bic x29, x11, x17, ror #47
  sub v22.4s, v22.4s, v23.4s
  bic x16, x5, x11, ror #42
  eor x11, x27, x11, ror #58
  eor x8, x14, x8
  bic x27, x8, x28, ror #31
  shl v7.4s, v10.4s, #13
  eor x29, x29, x8, ror #39
  eor x22, x22, x29, ror #61
  bic x8, x17, x8, ror #56
  eor x16, x16, x17, ror #25
  eor x17, x8, x28, ror #23
  eor x26, x26, x17, ror #44
  shl v9.4s, v7.4s, #10
  add x21, x21, #24
  mul v8.4s, v8.4s, v28.4s
  shl v23.4s, v23.4s, #13
  ldr x28, [x19, #216]
  eor x8, x13, x28, ror #43
  stp x29, x16, [x20, #40]
  ldr x29, [x19, #312]
  ldr x28, [x19, #264]
  eor x5, x27, x5, ror #47
  trn1 v28.4s, v19.4s, v30.4s
  shl v27.4s, v25.4s, #13
  eor x29, x14, x29, ror #63
  sub v18.4s, v8.4s, v25.4s
  eor x23, x23, x16, ror #19
  mls v12.4s, v21.4s, v0.4s
  eor x16, x12, x28, ror #3
  ldr x28, [x19, #368]
  trn2 v30.4s, v19.4s, v30.4s
  sub v2.4s, v11.4s, v2.4s
  bic x27, x29, x16, ror #19
  eor x27, x27, x8, ror #24
  stp x11, x5, [x20, #56]
  add v7.4s, v3.4s, v7.4s
  eor x24, x24, x11, ror #3
  sub v3.4s, v31.4s, v2.4s
  eor x25, x25, x5, ror #36
  eor x22, x22, x27, ror #39
  ldr x5, [x19, #360]
  sub v8.4s, v7.4s, v9.4s
  str x17, [x20, #72]
  eor x17, x4, x28, ror #25
  add v9.4s, v29.4s, v8.4s
  eor x5, x15, x5, ror #28
  ldp q7, q25, [x9, #576]
  add v11.4s, v26.4s, v12.4s
  bic x11, x8, x17, ror #47
  sub v19.4s, v17.4s, v24.4s
  eor x11, x11, x5, ror #57
  sub v10.4s, v29.4s, v8.4s
  st2 {v9.4s, v10.4s}, [x6], #32
  trn1 v10.4s, v5.4s, v19.4s
  mls v20.4s, v6.4s, v0.4s
  add v6.4s, v31.4s, v2.4s
  bic x28, x17, x5, ror #10
  eor x28, x28, x29, ror #57
  bic x5, x5, x29, ror #47
  add v17.4s, v18.4s, v27.4s
  ldp q21, q9, [x9, #448]
  bic x8, x16, x8, ror #5
  eor x29, x8, x17, ror #52
  eor x5, x5, x16, ror #2
  eor x25, x25, x11, ror #63
  ldr x16, [x19, #392]
  trn2 v24.4s, v6.4s, v3.4s
  ldp q2, q8, [x9, #608]
  ldr x8, [x19, #240]
  eor x24, x24, x28, ror #46
  eor x23, x23, x5, ror #56
  sqrdmulh v18.4s, v24.4s, v25.4s
  ldr x17, [x19, #248]
  eor x16, x14, x16, ror #2
  add v22.4s, v22.4s, v23.4s
  eor x17, x4, x17, ror #61
  eor x8, x15, x8, ror #20
  str x29, [x20, #112]
  trn2 v29.4s, v5.4s, v19.4s
  mul v5.4s, v24.4s, v7.4s
  stp x27, x5, [x20, #80]
  stp x28, x11, [x20, #96]
  ldr x28, [x19, #296]
  eor x11, x13, x28, ror #56
  shl v31.4s, v23.4s, #10
  sub v22.4s, v22.4s, v31.4s
  ldr x5, [x19, #344]
  bic x27, x11, x17, ror #38
  eor x27, x27, x8, ror #47
  eor x26, x26, x29, ror #58
  eor x5, x12, x5, ror #8
  bic x29, x5, x11, ror #5
  eor x29, x29, x17, ror #43
  bic x28, x16, x5, ror #41
  bic x17, x17, x8, ror #9
  bic x8, x8, x16, ror #35
  eor x5, x8, x5, ror #12
  eor x23, x23, x29, ror #49
  eor x8, x28, x11, ror #46
  stp x8, x5, [x20, #136]
  add v23.4s, v1.4s, v22.4s
  sub v24.4s, v1.4s, v22.4s
  sqrdmulh v9.4s, v30.4s, v9.4s
  sub v12.4s, v26.4s, v12.4s
  eor x16, x17, x16, ror #44
  eor x26, x26, x16, ror #28
  stp x27, x29, [x20, #120]
  mul v26.4s, v30.4s, v21.4s
  str x16, [x20, #152]
  ldr x17, [x19, #376]
  mls v5.4s, v18.4s, v0.4s
  ldr x29, [x19, #224]
  ldr x28, [x19, #272]
  ldr x11, [x19, #328]
  mul v19.4s, v29.4s, v2.4s
  st2 {v11.4s, v12.4s}, [x6], #32
  eor x11, x4, x11, ror #54
  sqrdmulh v11.4s, v29.4s, v8.4s
  eor x12, x12, x29, ror #50
  eor x13, x13, x17, ror #23
  bic x4, x13, x11, ror #25
  ldr x17, [x19, #320]
  eor x15, x15, x17, ror #58
  shl v31.4s, v27.4s, #10
  eor x28, x14, x28, ror #36
  bic x16, x15, x28, ror #48
  mls v26.4s, v9.4s, v0.4s
  eor x24, x24, x8, ror #8
  sub v1.4s, v19.4s, v11.4s
  bic x8, x12, x13, ror #60
  eor x22, x22, x27, ror #54
  sub v7.4s, v28.4s, v26.4s
  eor x17, x4, x15, ror #27
  eor x25, x25, x5, ror #37
  shl v12.4s, v11.4s, #13
  bic x14, x28, x12, ror #57
  eor x14, x14, x13, ror #53
  str x14, [x20, #192]
  eor x24, x24, x17, ror #62
  add x4, x19, #208
  add v19.4s, v4.4s, v20.4s
  eor x26, x26, x14, ror #9
  shl v9.4s, v12.4s, #10
  trn1 v8.4s, v6.4s, v3.4s
  add v29.4s, v1.4s, v12.4s
  sub v1.4s, v17.4s, v31.4s
  st2 {v23.4s, v24.4s}, [x6], #32
  bic x15, x11, x15, ror #2
  eor x13, x8, x11, ror #21
  sub v17.4s, v29.4s, v9.4s
  add v3.4s, v16.4s, v1.4s
  sub v2.4s, v10.4s, v17.4s
  sub v20.4s, v4.4s, v20.4s
  st2 {v19.4s, v20.4s}, [x6], #32
  add x7, x7, #64
  eor x16, x16, x12, ror #41
  stp x17, x13, [x20, #176]
  add v21.4s, v8.4s, v5.4s
  add v6.4s, v28.4s, v26.4s
  eor x29, x15, x28, ror #50
  eor x22, x22, x16, ror #25
  eor x23, x23, x29, ror #23
  sub v4.4s, v16.4s, v1.4s
  st2 {v3.4s, v4.4s}, [x6], #32
  st2 {v6.4s, v7.4s}, [x6], #32
  sub v22.4s, v8.4s, v5.4s
  eor x25, x25, x13, ror #2
  sub x19, x20, #208
  add x9, x9, #640
  stp x16, x29, [x20, #160]
  mov x20, x4
  st2 {v21.4s, v22.4s}, [x6], #32
  add v1.4s, v10.4s, v17.4s
  st2 {v1.4s, v2.4s}, [x6], #32
  subs x10, x10, #1
  b.ne Lfastpq_dsa_forward_tail_with_neon_loop1
  ret
FASTP_END fastpq_dsa_forward_tail_with_neon

FASTP_TEXT fastpq_dsa_row_head_neon
/* The layers on b0..b3, from x7 to x6 + 256 (b4, b5) + 64 (b2, b3) + 16 (b6, b7). Four doublings leave them below 15.2 q. */
  .p2align 6
FASTP_STATIC fastpq_dsa_row_head_neon
  movz x9, #4
  FASTP_ADR x8, Ldsa_neon_cyclic
  ldp q2, q3, [x8, #32]
  ldp q0, q1, [x8]
  .p2align 4
Lfastpq_dsa_row_head_neon_loop1:
  ldp q10, q17, [x7, #64]
  ldp q30, q19, [x7, #32]
  ldp q7, q14, [x7, #576]
  trn1 v24.4s, v17.4s, v14.4s
  trn2 v15.4s, v17.4s, v14.4s
  sub v26.4s, v24.4s, v15.4s
  ldp q12, q31, [x7, #544]
  trn1 v16.4s, v19.4s, v31.4s
  trn2 v13.4s, v19.4s, v31.4s
  sub v8.4s, v16.4s, v13.4s
  trn2 v28.4s, v10.4s, v7.4s
  mul v19.4s, v26.4s, v0.s[2]
  ldp q23, q9, [x7, #608]
  ldp q17, q29, [x7]
  add v11.4s, v16.4s, v13.4s
  ldp q20, q21, [x7, #96]
  sqrdmulh v6.4s, v26.4s, v0.s[3]
  trn2 v14.4s, v21.4s, v9.4s
  ldp q25, q31, [x7, #512]
  trn1 v18.4s, v29.4s, v31.4s
  trn1 v9.4s, v21.4s, v9.4s
  sqrdmulh v4.4s, v8.4s, v0.s[3]
  mls v19.4s, v6.4s, v0.s[0]
  trn1 v6.4s, v17.4s, v25.4s
  trn1 v22.4s, v30.4s, v12.4s
  trn2 v12.4s, v30.4s, v12.4s
  mul v16.4s, v8.4s, v0.s[2]
  sub v13.4s, v22.4s, v12.4s
  add v22.4s, v22.4s, v12.4s
  trn2 v12.4s, v29.4s, v31.4s
  sub v27.4s, v9.4s, v14.4s
  mul v21.4s, v27.4s, v0.s[2]
  mls v16.4s, v4.4s, v0.s[0]
  sqrdmulh v27.4s, v27.4s, v0.s[3]
  mls v21.4s, v27.4s, v0.s[0]
  add v8.4s, v13.4s, v16.4s
  sub v27.4s, v18.4s, v12.4s
  add v29.4s, v18.4s, v12.4s
  add v4.4s, v9.4s, v14.4s
  mul v18.4s, v27.4s, v0.s[2]
  add v5.4s, v24.4s, v15.4s
  trn1 v24.4s, v20.4s, v23.4s
  trn2 v14.4s, v20.4s, v23.4s
  sub v20.4s, v24.4s, v14.4s
  trn1 v10.4s, v10.4s, v7.4s
  sub v7.4s, v10.4s, v28.4s
  add v31.4s, v10.4s, v28.4s
  sqrdmulh v30.4s, v27.4s, v0.s[3]
  add v26.4s, v20.4s, v21.4s
  sqrdmulh v28.4s, v26.4s, v1.s[1]
  sub v20.4s, v20.4s, v21.4s
  sub v9.4s, v13.4s, v16.4s
  sub v13.4s, v22.4s, v11.4s
  mul v23.4s, v13.4s, v0.s[2]
  trn2 v25.4s, v17.4s, v25.4s
  sub v10.4s, v6.4s, v25.4s
  sqrdmulh v15.4s, v13.4s, v0.s[3]
  mul v12.4s, v8.4s, v1.s[0]
  add v27.4s, v24.4s, v14.4s
  mul v21.4s, v20.4s, v1.s[2]
  mul v24.4s, v26.4s, v1.s[0]
  mls v24.4s, v28.4s, v0.s[0]
  sqrdmulh v20.4s, v20.4s, v1.s[3]
  mls v18.4s, v30.4s, v0.s[0]
  add v17.4s, v6.4s, v25.4s
  sqrdmulh v26.4s, v8.4s, v1.s[1]
  add v28.4s, v17.4s, v29.4s
  add v22.4s, v22.4s, v11.4s
  add v14.4s, v27.4s, v4.4s
  sub v13.4s, v7.4s, v19.4s
  add v7.4s, v7.4s, v19.4s
  add v25.4s, v31.4s, v5.4s
  mls v23.4s, v15.4s, v0.s[0]
  add v6.4s, v28.4s, v22.4s
  sub v19.4s, v7.4s, v24.4s
  sqrdmulh v11.4s, v9.4s, v1.s[3]
  shl v15.4s, v20.4s, #13
  sub v4.4s, v27.4s, v4.4s
  mul v27.4s, v4.4s, v0.s[2]
  add v8.4s, v10.4s, v18.4s
  shl v30.4s, v15.4s, #10
  sub v21.4s, v21.4s, v20.4s
  shl v16.4s, v26.4s, #13
  add v7.4s, v7.4s, v24.4s
  add v15.4s, v21.4s, v15.4s
  sqrdmulh v20.4s, v4.4s, v0.s[3]
  mls v27.4s, v20.4s, v0.s[0]
  sub v24.4s, v15.4s, v30.4s
  sqrdmulh v15.4s, v7.4s, v2.s[1]
  sub v30.4s, v17.4s, v29.4s
  add v17.4s, v13.4s, v24.4s
  sub v10.4s, v10.4s, v18.4s
  sub v18.4s, v13.4s, v24.4s
  sub v5.4s, v31.4s, v5.4s
  sub v4.4s, v12.4s, v26.4s
  mul v12.4s, v9.4s, v1.s[2]
  shl v24.4s, v16.4s, #10
  mls v12.4s, v11.4s, v0.s[0]
  sub v9.4s, v30.4s, v23.4s
  add v21.4s, v25.4s, v14.4s
  add v13.4s, v6.4s, v21.4s
  mul v11.4s, v7.4s, v2.s[0]
  sub v20.4s, v28.4s, v22.4s
  add v28.4s, v4.4s, v16.4s
  sqrdmulh v31.4s, v19.4s, v3.s[1]
  sub v7.4s, v6.4s, v21.4s
  add v16.4s, v30.4s, v23.4s
  sub v22.4s, v25.4s, v14.4s
  mls v11.4s, v15.4s, v0.s[0]
  add v15.4s, v5.4s, v27.4s
  sub v28.4s, v28.4s, v24.4s
  sqrdmulh v26.4s, v15.4s, v1.s[1]
  mul v23.4s, v19.4s, v3.s[0]
  sub v19.4s, v5.4s, v27.4s
  sqrdmulh v6.4s, v17.4s, v2.s[3]
  mul v25.4s, v15.4s, v1.s[0]
  add v24.4s, v10.4s, v12.4s
  shl v29.4s, v31.4s, #13
  add v15.4s, v8.4s, v28.4s
  sub v4.4s, v10.4s, v12.4s
  sub v10.4s, v8.4s, v28.4s
  sub v14.4s, v15.4s, v11.4s
  mls v25.4s, v26.4s, v0.s[0]
  mul v27.4s, v17.4s, v2.s[2]
  add v11.4s, v15.4s, v11.4s
  mls v27.4s, v6.4s, v0.s[0]
  mul v28.4s, v22.4s, v0.s[2]
  sub v8.4s, v23.4s, v31.4s
  add v31.4s, v8.4s, v29.4s
  sqrdmulh v5.4s, v22.4s, v0.s[3]
  shl v17.4s, v29.4s, #10
  sub v23.4s, v16.4s, v25.4s
  sqrdmulh v15.4s, v19.4s, v1.s[3]
  trn2 v21.4s, v13.4s, v11.4s
  sub v26.4s, v31.4s, v17.4s
  mls v28.4s, v5.4s, v0.s[0]
  add v22.4s, v24.4s, v27.4s
  sqrdmulh v29.4s, v18.4s, v3.s[3]
  add v31.4s, v20.4s, v28.4s
  add v25.4s, v16.4s, v25.4s
  add v16.4s, v10.4s, v26.4s
  trn1 v30.4s, v7.4s, v14.4s
  mul v5.4s, v18.4s, v3.s[2]
  sub v18.4s, v24.4s, v27.4s
  trn2 v24.4s, v23.4s, v18.4s
  sub v10.4s, v10.4s, v26.4s
  trn1 v26.4s, v25.4s, v22.4s
  trn1 v12.4s, v23.4s, v18.4s
  trn2 v8.4s, v25.4s, v22.4s
  mul v27.4s, v19.4s, v1.s[2]
  mls v27.4s, v15.4s, v0.s[0]
  trn1 v23.4s, v13.4s, v11.4s
  mls v5.4s, v29.4s, v0.s[0]
  add v29.4s, v4.4s, v5.4s
  trn1 v25.4s, v31.4s, v16.4s
  sub v22.4s, v9.4s, v27.4s
  trn2 v17.2d, v21.2d, v8.2d
  sub v4.4s, v4.4s, v5.4s
  trn2 v6.4s, v7.4s, v14.4s
  sub v28.4s, v20.4s, v28.4s
  trn2 v15.4s, v28.4s, v10.4s
  add v11.4s, v9.4s, v27.4s
  trn1 v5.2d, v6.2d, v24.2d
  trn2 v9.2d, v23.2d, v26.2d
  stp q9, q17, [x6, #32]
  trn1 v10.4s, v28.4s, v10.4s
  trn1 v14.4s, v22.4s, v4.4s
  trn1 v23.2d, v23.2d, v26.2d
  trn2 v20.4s, v22.4s, v4.4s
  trn1 v19.2d, v30.2d, v12.2d
  stp q19, q5, [x6, #128]
  trn1 v22.2d, v21.2d, v8.2d
  trn1 v17.2d, v15.2d, v20.2d
  stp q23, q22, [x6]
  trn2 v5.2d, v30.2d, v12.2d
  trn2 v30.2d, v10.2d, v14.2d
  trn1 v12.4s, v11.4s, v29.4s
  trn2 v22.2d, v25.2d, v12.2d
  trn2 v19.2d, v6.2d, v24.2d
  stp q5, q19, [x6, #160]
  trn2 v4.4s, v31.4s, v16.4s
  trn2 v6.4s, v11.4s, v29.4s
  trn1 v11.2d, v4.2d, v6.2d
  add x7, x7, #128
  trn1 v13.2d, v10.2d, v14.2d
  stp q13, q17, [x6, #192]
  trn2 v21.2d, v15.2d, v20.2d
  stp q30, q21, [x6, #224]
  trn2 v18.2d, v4.2d, v6.2d
  trn1 v7.2d, v25.2d, v12.2d
  stp q7, q11, [x6, #64]
  stp q22, q18, [x6, #96]
  add x6, x6, #256
  subs x9, x9, #1
  b.ne Lfastpq_dsa_row_head_neon_loop1
  ret
FASTP_END fastpq_dsa_row_head_neon

FASTP_TEXT fastpq_dsa_row_head_with_neon
/* The layers on b0..b3, from x7 to x6 + 256 (b4, b5) + 64 (b2, b3) + 16 (b6, b7). Four doublings leave them below 15.2 q. Each loop iteration has 2 rounds of the job. */
  .p2align 6
FASTP_STATIC fastpq_dsa_row_head_with_neon
  FASTP_ADR x9, Ldsa_neon_cyclic
  ldp q0, q1, [x9]
  ldp q2, q3, [x9, #32]
  movz x9, #4
  .p2align 4
Lfastpq_dsa_row_head_with_neon_loop1:
  ldr x28, [x19, #208]
  ldp q7, q5, [x7, #96]
  eor x10, x26, x23, ror #63
  ldp q11, q4, [x7, #544]
  eor x14, x25, x22, ror #63
  ldp q19, q25, [x7, #32]
  eor x11, x22, x24, ror #63
  ldp q31, q29, [x7, #608]
  ldp q13, q9, [x7, #512]
  ldp q12, q23, [x7, #576]
  trn2 v14.4s, v5.4s, v29.4s
  ldr x17, [x19, #256]
  trn1 v6.4s, v5.4s, v29.4s
  sub v16.4s, v6.4s, v14.4s
  sqrdmulh v27.4s, v16.4s, v0.s[3]
  ldr x8, [x19, #304]
  ldp q18, q30, [x7, #64]
  eor x12, x23, x25, ror #63
  trn1 v20.4s, v25.4s, v4.4s
  eor x8, x12, x8, ror #46
  eor x13, x24, x26, ror #63
  eor x28, x10, x28
  ldr x27, [x19, #400]
  eor x16, x14, x27, ror #9
  bic x15, x28, x16, ror #50
  ldp q24, q8, [x7]
  eor x4, x11, x17, ror #19
  bic x17, x4, x28, ror #44
  eor x17, x17, x16, ror #30
  ror x26, x17, #20
  ldr x5, [x19, #352]
  eor x5, x13, x5, ror #37
  bic x27, x16, x5, ror #57
  eor x15, x15, x5, ror #43
  trn1 v29.4s, v8.4s, v9.4s
  bic x29, x8, x4, ror #63
  eor x28, x28, x29, ror #21
  trn2 v21.4s, v25.4s, v4.4s
  add v22.4s, v6.4s, v14.4s
  sub v4.4s, v20.4s, v21.4s
  trn2 v6.4s, v8.4s, v9.4s
  mul v28.4s, v16.4s, v0.s[2]
  mov x25, x15
  eor x29, x27, x8, ror #35
  ror x24, x29, #50
  stp x29, x15, [x20, #16]
  bic x8, x5, x8, ror #42
  ldr x16, [x21]
  eor x28, x28, x16
  mov x22, x28
  trn1 v15.4s, v7.4s, v31.4s
  eor x8, x8, x4, ror #41
  ldr x4, [x19, #384]
  ror x23, x8, #43
  sqrdmulh v26.4s, v4.4s, v0.s[3]
  mul v17.4s, v4.4s, v0.s[2]
  stp x28, x8, [x20]
  mls v28.4s, v27.4s, v0.s[0]
  trn1 v14.4s, v30.4s, v23.4s
  trn2 v25.4s, v7.4s, v31.4s
  trn2 v9.4s, v30.4s, v23.4s
  ldr x27, [x19, #232]
  eor x5, x12, x4, ror #62
  ldr x16, [x19, #336]
  eor x29, x11, x16, ror #49
  str x17, [x20, #32]
  sub v30.4s, v14.4s, v9.4s
  add v21.4s, v20.4s, v21.4s
  add v8.4s, v14.4s, v9.4s
  bic x16, x5, x29, ror #16
  trn1 v14.4s, v19.4s, v11.4s
  ldr x17, [x19, #288]
  sub v4.4s, v29.4s, v6.4s
  sqrdmulh v16.4s, v4.4s, v0.s[3]
  trn1 v9.4s, v18.4s, v12.4s
  add v23.4s, v15.4s, v25.4s
  trn2 v11.4s, v19.4s, v11.4s
  ldr x4, [x19, #280]
  eor x15, x10, x17, ror #39
  eor x8, x13, x27
  add v5.4s, v14.4s, v11.4s
  bic x27, x8, x5, ror #31
  trn2 v19.4s, v24.4s, v13.4s
  sqrdmulh v31.4s, v30.4s, v0.s[3]
  mul v7.4s, v30.4s, v0.s[2]
  bic x17, x29, x15, ror #42
  eor x28, x27, x29, ror #47
  eor x25, x25, x28, ror #36
  eor x4, x14, x4, ror #44
  bic x27, x4, x8, ror #56
  sub v27.4s, v15.4s, v25.4s
  bic x29, x15, x4, ror #47
  eor x17, x17, x4, ror #25
  eor x4, x27, x5, ror #23
  sub v15.4s, v14.4s, v11.4s
  eor x5, x16, x15, ror #58
  trn2 v10.4s, v18.4s, v12.4s
  sub v18.4s, v9.4s, v10.4s
  eor x8, x29, x8, ror #39
  eor x23, x23, x17, ror #19
  mul v14.4s, v4.4s, v0.s[2]
  eor x24, x24, x5, ror #3
  add v25.4s, v27.4s, v28.4s
  sub v20.4s, v27.4s, v28.4s
  ldr x16, [x19, #312]
  trn1 v30.4s, v24.4s, v13.4s
  ldr x27, [x19, #216]
  mul v12.4s, v25.4s, v1.s[0]
  ldr x29, [x19, #360]
  eor x29, x14, x29, ror #28
  ldr x15, [x19, #368]
  stp x8, x17, [x20, #40]
  eor x16, x13, x16, ror #63
  mls v7.4s, v31.4s, v0.s[0]
  eor x26, x26, x4, ror #44
  stp x5, x28, [x20, #56]
  ldr x17, [x19, #264]
  eor x17, x12, x17, ror #3
  eor x15, x10, x15, ror #25
  bic x28, x29, x16, ror #47
  eor x22, x22, x8, ror #61
  sqrdmulh v31.4s, v20.4s, v1.s[3]
  eor x27, x11, x27, ror #43
  add v10.4s, v9.4s, v10.4s
  bic x5, x17, x27, ror #5
  eor x8, x28, x17, ror #2
  bic x28, x16, x17, ror #19
  add v13.4s, v30.4s, v19.4s
  sub v11.4s, v5.4s, v21.4s
  add v24.4s, v29.4s, v6.4s
  eor x5, x5, x15, ror #52
  mls v17.4s, v26.4s, v0.s[0]
  eor x26, x26, x5, ror #58
  bic x17, x27, x15, ror #47
  eor x17, x17, x29, ror #57
  mls v14.4s, v16.4s, v0.s[0]
  eor x27, x28, x27, ror #24
  eor x22, x22, x27, ror #39
  sub v28.4s, v23.4s, v22.4s
  str x4, [x20, #72]
  bic x4, x15, x29, ror #10
  stp x27, x8, [x20, #80]
  ldr x15, [x19, #248]
  ldr x28, [x19, #344]
  eor x15, x10, x15, ror #61
  ldr x27, [x19, #296]
  ldr x29, [x19, #240]
  mul v29.4s, v11.4s, v0.s[2]
  sqrdmulh v4.4s, v25.4s, v1.s[1]
  add v9.4s, v5.4s, v21.4s
  str x5, [x20, #112]
  ldr x5, [x19, #392]
  eor x23, x23, x8, ror #56
  eor x8, x4, x16, ror #57
  stp x8, x17, [x20, #96]
  sub v5.4s, v10.4s, v8.4s
  eor x25, x25, x17, ror #63
  eor x17, x12, x28, ror #8
  ldr x16, [x19, #272]
  eor x28, x13, x16, ror #36
  mul v25.4s, v28.4s, v0.s[2]
  eor x13, x13, x5, ror #2
  eor x27, x11, x27, ror #56
  bic x5, x17, x27, ror #5
  eor x4, x5, x15, ror #43
  eor x16, x14, x29, ror #20
  bic x5, x16, x13, ror #35
  sqrdmulh v27.4s, v11.4s, v0.s[3]
  eor x23, x23, x4, ror #49
  sqrdmulh v6.4s, v28.4s, v0.s[3]
  add v26.4s, v10.4s, v8.4s
  add v8.4s, v23.4s, v22.4s
  sub v28.4s, v26.4s, v8.4s
  sub v11.4s, v15.4s, v17.4s
  eor x5, x5, x17, ror #12
  add v15.4s, v15.4s, v17.4s
  sub v19.4s, v30.4s, v19.4s
  bic x17, x13, x17, ror #41
  sub v22.4s, v19.4s, v14.4s
  bic x29, x15, x16, ror #9
  eor x24, x24, x8, ror #46
  mls v29.4s, v27.4s, v0.s[0]
  eor x13, x29, x13, ror #44
  bic x8, x27, x15, ror #38
  ldr x15, [x19, #376]
  eor x26, x26, x13, ror #28
  str x13, [x20, #152]
  sqrdmulh v23.4s, v11.4s, v1.s[3]
  eor x13, x8, x16, ror #47
  eor x16, x11, x15, ror #23
  ldr x8, [x19, #224]
  mls v25.4s, v6.4s, v0.s[0]
  add v27.4s, v13.4s, v24.4s
  eor x29, x17, x27, ror #46
  add v10.4s, v18.4s, v7.4s
  sub v16.4s, v13.4s, v24.4s
  add v13.4s, v19.4s, v14.4s
  mls v12.4s, v4.4s, v0.s[0]
  ldr x15, [x19, #328]
  eor x15, x10, x15, ror #54
  stp x13, x4, [x20, #120]
  ldr x11, [x19, #320]
  eor x10, x12, x8, ror #50
  bic x8, x28, x10, ror #57
  eor x17, x14, x11, ror #58
  add v14.4s, v10.4s, v12.4s
  shl v4.4s, v31.4s, #13
  shl v21.4s, v4.4s, #10
  sub v19.4s, v18.4s, v7.4s
  eor x27, x8, x16, ror #53
  str x27, [x20, #192]
  bic x8, x15, x17, ror #2
  sqrdmulh v30.4s, v15.4s, v1.s[1]
  add x7, x7, #128
  bic x12, x17, x28, ror #48
  eor x22, x22, x13, ror #54
  mul v6.4s, v20.4s, v1.s[2]
  sub v6.4s, v6.4s, v31.4s
  bic x4, x10, x16, ror #60
  stp x29, x5, [x20, #136]
  eor x14, x8, x28, ror #50
  eor x26, x26, x27, ror #9
  add v24.4s, v5.4s, v25.4s
  sub v17.4s, v5.4s, v25.4s
  eor x12, x12, x10, ror #41
  ldr x28, [x20, #96]
  eor x10, x4, x15, ror #21
  sub v10.4s, v10.4s, v12.4s
  eor x25, x25, x5, ror #37
  eor x22, x22, x12, ror #25
  mul v15.4s, v15.4s, v1.s[0]
  eor x23, x23, x14, ror #23
  eor x13, x26, x23, ror #63
  shl v20.4s, v30.4s, #13
  eor x24, x24, x29, ror #8
  ldr x8, [x20, #144]
  sub v15.4s, v15.4s, v30.4s
  add v12.4s, v15.4s, v20.4s
  ldr x29, [x20]
  bic x5, x16, x15, ror #25
  eor x15, x5, x17, ror #27
  ldr x4, [x20, #48]
  mul v11.4s, v11.4s, v1.s[2]
  eor x25, x25, x10, ror #2
  stp x15, x10, [x20, #176]
  eor x5, x23, x25, ror #63
  eor x11, x5, x28, ror #46
  eor x15, x24, x15, ror #62
  eor x27, x13, x29
  add v15.4s, v6.4s, v4.4s
  ldr x10, [x20, #192]
  sqrdmulh v30.4s, v14.4s, v2.s[1]
  stp x12, x14, [x20, #160]
  add v7.4s, v26.4s, v8.4s
  mls v11.4s, v23.4s, v0.s[0]
  shl v4.4s, v20.4s, #10
  eor x14, x22, x15, ror #63
  eor x12, x14, x4, ror #19
  eor x17, x15, x26, ror #63
  eor x8, x17, x8, ror #37
  bic x28, x11, x12, ror #63
  eor x28, x27, x28, ror #21
  sub v5.4s, v12.4s, v4.4s
  bic x4, x12, x27, ror #44
  add v18.4s, v27.4s, v9.4s
  ldr x16, [x20, #104]
  add v25.4s, v13.4s, v5.4s
  sub v8.4s, v16.4s, v29.4s
  eor x15, x25, x22, ror #63
  eor x10, x15, x10, ror #9
  add v26.4s, v18.4s, v7.4s
  mul v6.4s, v14.4s, v2.s[0]
  add v12.4s, v16.4s, v29.4s
  sub v16.4s, v18.4s, v7.4s
  eor x4, x4, x10, ror #30
  sqrdmulh v23.4s, v17.4s, v1.s[3]
  ldr x29, [x21, #8]
  eor x28, x28, x29
  bic x29, x8, x11, ror #42
  eor x29, x29, x12, ror #41
  bic x12, x27, x10, ror #50
  bic x27, x10, x8, ror #57
  ror x26, x4, #20
  ldr x10, [x20, #72]
  mls v6.4s, v30.4s, v0.s[0]
  sub v29.4s, v25.4s, v6.4s
  stp x28, x29, [x19, #208]
  sqrdmulh v31.4s, v24.4s, v1.s[1]
  sub v14.4s, v15.4s, v21.4s
  add v7.4s, v19.4s, v14.4s
  mov x22, x28
  eor x11, x27, x11, ror #35
  sub v4.4s, v13.4s, v5.4s
  ror x23, x29, #43
  eor x12, x12, x8, ror #43
  stp x11, x12, [x19, #224]
  add v30.4s, v22.4s, v11.4s
  sqrdmulh v20.4s, v7.4s, v2.s[3]
  ldr x8, [x20, #80]
  str x4, [x19, #240]
  sub v5.4s, v22.4s, v11.4s
  eor x4, x15, x10, ror #44
  ldr x29, [x20, #176]
  mov x25, x12
  eor x8, x13, x8, ror #39
  add v6.4s, v25.4s, v6.4s
  mul v13.4s, v7.4s, v2.s[2]
  ldr x27, [x20, #128]
  eor x27, x14, x27, ror #49
  bic x28, x27, x8, ror #42
  trn1 v22.4s, v16.4s, v29.4s
  ror x24, x11, #50
  eor x28, x28, x4, ror #25
  eor x29, x5, x29, ror #62
  ldr x10, [x20, #24]
  mul v18.4s, v24.4s, v1.s[0]
  bic x12, x8, x4, ror #47
  eor x11, x17, x10
  eor x12, x12, x11, ror #39
  trn2 v15.4s, v16.4s, v29.4s
  eor x22, x22, x12, ror #61
  mls v13.4s, v20.4s, v0.s[0]
  sub v11.4s, v30.4s, v13.4s
  add v16.4s, v30.4s, v13.4s
  bic x10, x29, x27, ror #16
  stp x12, x28, [x19, #248]
  mls v18.4s, v31.4s, v0.s[0]
  eor x8, x10, x8, ror #58
  add v21.4s, v12.4s, v18.4s
  eor x24, x24, x8, ror #3
  ldr x12, [x20, #160]
  eor x23, x23, x28, ror #19
  eor x28, x13, x12, ror #25
  mul v31.4s, v10.4s, v3.s[0]
  trn2 v25.4s, v26.4s, v6.4s
  bic x10, x11, x29, ror #31
  trn1 v6.4s, v26.4s, v6.4s
  bic x12, x4, x11, ror #56
  ldr x11, [x20, #152]
  eor x11, x15, x11, ror #28
  eor x12, x12, x29, ror #23
  ldr x29, [x20, #8]
  sqrdmulh v30.4s, v10.4s, v3.s[1]
  sub v12.4s, v12.4s, v18.4s
  trn2 v26.4s, v12.4s, v11.4s
  trn2 v18.4s, v21.4s, v16.4s
  eor x10, x10, x27, ror #47
  ldr x27, [x20, #56]
  eor x25, x25, x10, ror #36
  sub v7.4s, v19.4s, v14.4s
  trn2 v19.2d, v25.2d, v18.2d
  stp x8, x10, [x19, #264]
  bic x10, x28, x11, ror #10
  eor x4, x5, x27, ror #3
  sub v27.4s, v27.4s, v9.4s
  eor x27, x17, x16, ror #63
  str x12, [x19, #280]
  eor x10, x10, x27, ror #57
  trn1 v16.4s, v21.4s, v16.4s
  mul v20.4s, v7.4s, v3.s[2]
  trn1 v10.2d, v15.2d, v26.2d
  sqrdmulh v14.4s, v7.4s, v3.s[3]
  bic x16, x11, x27, ror #47
  trn1 v21.4s, v12.4s, v11.4s
  sub v9.4s, v31.4s, v30.4s
  shl v29.4s, v30.4s, #13
  eor x8, x14, x29, ror #43
  sqrdmulh v13.4s, v28.4s, v0.s[3]
  bic x27, x27, x4, ror #19
  eor x29, x16, x4, ror #2
  bic x16, x8, x28, ror #47
  eor x11, x16, x11, ror #57
  eor x27, x27, x8, ror #24
  bic x8, x4, x8, ror #5
  eor x23, x23, x29, ror #56
  ldr x4, [x20, #136]
  ldr x16, [x20, #184]
  eor x25, x25, x11, ror #63
  mul v7.4s, v17.4s, v1.s[2]
  eor x8, x8, x28, ror #52
  ldr x28, [x20, #40]
  eor x26, x26, x12, ror #44
  add x21, x21, #16
  mul v12.4s, v28.4s, v0.s[2]
  mls v12.4s, v13.4s, v0.s[0]
  eor x26, x26, x8, ror #58
  stp x27, x29, [x19, #288]
  eor x24, x24, x10, ror #46
  ldr x12, [x20, #88]
  trn2 v30.2d, v15.2d, v26.2d
  stp x10, x11, [x19, #304]
  eor x16, x17, x16, ror #2
  str x8, [x19, #320]
  ldr x29, [x20, #32]
  shl v11.4s, v29.4s, #10
  eor x12, x14, x12, ror #56
  mls v7.4s, v23.4s, v0.s[0]
  eor x8, x5, x4, ror #8
  eor x22, x22, x27, ror #39
  bic x4, x8, x12, ror #5
  eor x27, x15, x29, ror #20
  mls v20.4s, v14.4s, v0.s[0]
  eor x28, x13, x28, ror #61
  trn1 v25.2d, v25.2d, v18.2d
  bic x29, x16, x8, ror #41
  add v24.4s, v9.4s, v29.4s
  eor x11, x4, x28, ror #43
  trn1 v18.2d, v6.2d, v16.2d
  bic x10, x12, x28, ror #38
  trn2 v15.2d, v22.2d, v21.2d
  sub v9.4s, v24.4s, v11.4s
  eor x4, x10, x27, ror #47
  sub v31.4s, v4.4s, v9.4s
  stp q18, q25, [x6]
  eor x23, x23, x11, ror #49
  eor x22, x22, x4, ror #54
  bic x10, x28, x27, ror #9
  bic x28, x27, x16, ror #35
  eor x27, x10, x16, ror #44
  stp q15, q30, [x6, #160]
  eor x8, x28, x8, ror #12
  eor x25, x25, x8, ror #37
  ldr x16, [x20, #168]
  eor x26, x26, x27, ror #28
  sub v23.4s, v5.4s, v20.4s
  add v11.4s, v5.4s, v20.4s
  sub v24.4s, v8.4s, v7.4s
  trn1 v21.2d, v22.2d, v21.2d
  trn1 v15.4s, v24.4s, v23.4s
  trn2 v26.2d, v6.2d, v16.2d
  eor x29, x29, x12, ror #46
  sub v22.4s, v27.4s, v12.4s
  add v18.4s, v8.4s, v7.4s
  stp x4, x11, [x19, #328]
  trn2 v16.4s, v22.4s, v31.4s
  add v29.4s, v4.4s, v9.4s
  ldr x12, [x20, #120]
  eor x28, x13, x12, ror #54
  ldr x13, [x20, #16]
  eor x14, x14, x16, ror #23
  eor x12, x5, x13, ror #50
  trn2 v25.4s, v18.4s, v11.4s
  add v14.4s, v27.4s, v12.4s
  ldr x13, [x20, #64]
  eor x13, x17, x13, ror #36
  ldr x11, [x20, #112]
  trn1 v12.4s, v18.4s, v11.4s
  stp x29, x8, [x19, #344]
  eor x15, x15, x11, ror #58
  bic x11, x15, x13, ror #48
  stp q26, q19, [x6, #32]
  eor x16, x11, x12, ror #41
  bic x4, x13, x12, ror #57
  bic x10, x28, x15, ror #2
  bic x8, x12, x14, ror #60
  eor x11, x4, x14, ror #53
  trn1 v17.4s, v14.4s, v29.4s
  trn1 v9.2d, v17.2d, v12.2d
  bic x5, x14, x28, ror #25
  trn2 v4.4s, v24.4s, v23.4s
  trn1 v24.2d, v16.2d, v4.2d
  trn2 v27.2d, v16.2d, v4.2d
  eor x13, x10, x13, ror #50
  eor x17, x5, x15, ror #27
  eor x23, x23, x13, ror #23
  trn1 v30.4s, v22.4s, v31.4s
  eor x8, x8, x28, ror #21
  eor x22, x22, x16, ror #25
  eor x26, x26, x11, ror #9
  str x27, [x19, #360]
  trn2 v26.2d, v30.2d, v15.2d
  stp q26, q27, [x6, #224]
  trn2 v22.4s, v14.4s, v29.4s
  eor x25, x25, x8, ror #2
  stp q21, q10, [x6, #128]
  trn1 v10.2d, v22.2d, v25.2d
  stp x16, x13, [x19, #368]
  eor x13, x24, x29, ror #8
  eor x24, x13, x17, ror #62
  trn1 v13.2d, v30.2d, v15.2d
  str x11, [x19, #400]
  stp q13, q24, [x6, #192]
  trn2 v28.2d, v17.2d, v12.2d
  trn2 v29.2d, v22.2d, v25.2d
  stp q28, q29, [x6, #96]
  stp x17, x8, [x19, #384]
  stp q9, q10, [x6, #64]
  add x6, x6, #256
  subs x9, x9, #1
  b.ne Lfastpq_dsa_row_head_with_neon_loop1
  ret
FASTP_END fastpq_dsa_row_head_with_neon

FASTP_TEXT fastpq_dsa_row_tail_neon
/* The layers on b4..b7 and the twist, from x7 to x6 + 256 (b2, b3) + 16 (b4..b7). The results are bounded by 0.54 q in absolute value. */
  .p2align 6
FASTP_STATIC fastpq_dsa_row_tail_neon
  movz w8, #57345
  movk w8, #127, lsl #16
  movz x10, #4
  FASTP_ADR x9, Ldsa_neon_twist
  dup v0.4s, w8
  .p2align 4
Lfastpq_dsa_row_tail_neon_loop1:
  ldp q16, q5, [x9]
  ldp q1, q18, [x7, #800]
  sqrdmulh v27.4s, v18.4s, v5.4s
  mul v6.4s, v1.4s, v16.4s
  ldp q30, q26, [x7, #768]
  ldp q28, q20, [x7, #512]
  sqrdmulh v2.4s, v26.4s, v5.4s
  sqrdmulh v25.4s, v30.4s, v5.4s
  ldp q31, q17, [x7, #256]
  shl v3.4s, v27.4s, #13
  sqrdmulh v22.4s, v1.4s, v5.4s
  mul v21.4s, v30.4s, v16.4s
  mul v4.4s, v31.4s, v16.4s
  mul v24.4s, v18.4s, v16.4s
  shl v1.4s, v22.4s, #13
  ldp q29, q19, [x7, #288]
  shl v8.4s, v25.4s, #13
  mul v30.4s, v19.4s, v16.4s
  sub v21.4s, v21.4s, v25.4s
  sqrdmulh v23.4s, v19.4s, v5.4s
  sub v18.4s, v24.4s, v27.4s
  shl v19.4s, v8.4s, #10
  mul v7.4s, v26.4s, v16.4s
  sub v22.4s, v6.4s, v22.4s
  sqrdmulh v24.4s, v31.4s, v5.4s
  add v9.4s, v22.4s, v1.4s
  sqrdmulh v31.4s, v17.4s, v5.4s
  sub v7.4s, v7.4s, v2.4s
  shl v26.4s, v3.4s, #10
  mls v4.4s, v24.4s, v0.4s
  mul v17.4s, v17.4s, v16.4s
  mul v27.4s, v29.4s, v16.4s
  mls v30.4s, v23.4s, v0.4s
  shl v22.4s, v2.4s, #13
  add v25.4s, v7.4s, v22.4s
  shl v2.4s, v22.4s, #10
  add v6.4s, v21.4s, v8.4s
  sub v8.4s, v25.4s, v2.4s
  add v18.4s, v18.4s, v3.4s
  mls v17.4s, v31.4s, v0.4s
  sub v26.4s, v18.4s, v26.4s
  ldp q16, q31, [x7, #544]
  add v7.4s, v20.4s, v8.4s
  add v3.4s, v31.4s, v26.4s
  sqrdmulh v22.4s, v29.4s, v5.4s
  ldp q25, q29, [x9, #32]
  shl v1.4s, v1.4s, #10
  sub v2.4s, v9.4s, v1.4s
  sqrdmulh v1.4s, v3.4s, v29.4s
  sub v18.4s, v16.4s, v2.4s
  ldp q24, q21, [x7]
  sub v5.4s, v20.4s, v8.4s
  sub v20.4s, v6.4s, v19.4s
  sqrdmulh v19.4s, v7.4s, v29.4s
  mls v27.4s, v22.4s, v0.4s
  add v23.4s, v24.4s, v4.4s
  sub v24.4s, v24.4s, v4.4s
  mul v8.4s, v3.4s, v25.4s
  ldp q3, q6, [x7, #32]
  add v16.4s, v16.4s, v2.4s
  mls v8.4s, v1.4s, v0.4s
  sub v2.4s, v6.4s, v30.4s
  mul v9.4s, v16.4s, v25.4s
  sub v1.4s, v31.4s, v26.4s
  sqrdmulh v26.4s, v16.4s, v29.4s
  shl v31.4s, v19.4s, #13
  add v22.4s, v21.4s, v17.4s
  sub v17.4s, v21.4s, v17.4s
  mul v4.4s, v7.4s, v25.4s
  sub v7.4s, v9.4s, v26.4s
  sub v4.4s, v4.4s, v19.4s
  add v30.4s, v6.4s, v30.4s
  shl v9.4s, v26.4s, #13
  add v7.4s, v7.4s, v9.4s
  sub v6.4s, v28.4s, v20.4s
  add v21.4s, v28.4s, v20.4s
  sqrdmulh v29.4s, v21.4s, v29.4s
  mul v28.4s, v21.4s, v25.4s
  add v26.4s, v3.4s, v27.4s
  ldp q21, q25, [x9, #64]
  sub v19.4s, v3.4s, v27.4s
  add v27.4s, v4.4s, v31.4s
  mul v3.4s, v6.4s, v21.4s
  mul v16.4s, v18.4s, v21.4s
  shl v31.4s, v31.4s, #10
  sub v4.4s, v30.4s, v8.4s
  add v20.4s, v30.4s, v8.4s
  sqrdmulh v8.4s, v6.4s, v25.4s
  mul v6.4s, v1.4s, v21.4s
  sub v3.4s, v3.4s, v8.4s
  mls v28.4s, v29.4s, v0.4s
  sqrdmulh v30.4s, v1.4s, v25.4s
  shl v1.4s, v9.4s, #10
  mls v6.4s, v30.4s, v0.4s
  sqrdmulh v9.4s, v18.4s, v25.4s
  shl v29.4s, v9.4s, #13
  shl v8.4s, v8.4s, #13
  add v18.4s, v2.4s, v6.4s
  sub v6.4s, v2.4s, v6.4s
  sub v2.4s, v27.4s, v31.4s
  mul v30.4s, v5.4s, v21.4s
  sub v9.4s, v16.4s, v9.4s
  shl v21.4s, v8.4s, #10
  ldp q16, q31, [x9, #96]
  sqrdmulh v25.4s, v5.4s, v25.4s
  sub v1.4s, v7.4s, v1.4s
  sqrdmulh v7.4s, v20.4s, v31.4s
  add v9.4s, v9.4s, v29.4s
  shl v29.4s, v29.4s, #10
  sub v27.4s, v23.4s, v28.4s
  add v8.4s, v3.4s, v8.4s
  add v3.4s, v22.4s, v2.4s
  add v5.4s, v23.4s, v28.4s
  sub v23.4s, v9.4s, v29.4s
  sub v9.4s, v22.4s, v2.4s
  sub v28.4s, v8.4s, v21.4s
  sqrdmulh v21.4s, v3.4s, v31.4s
  add v8.4s, v26.4s, v1.4s
  sub v1.4s, v26.4s, v1.4s
  ldp q26, q22, [x9, #128]
  mls v30.4s, v25.4s, v0.4s
  add v25.4s, v17.4s, v30.4s
  sqrdmulh v31.4s, v25.4s, v22.4s
  mul v2.4s, v20.4s, v16.4s
  sqrdmulh v22.4s, v18.4s, v22.4s
  mul v20.4s, v3.4s, v16.4s
  sub v16.4s, v20.4s, v21.4s
  mul v3.4s, v25.4s, v26.4s
  mul v29.4s, v18.4s, v26.4s
  shl v21.4s, v21.4s, #13
  add v25.4s, v16.4s, v21.4s
  sub v20.4s, v17.4s, v30.4s
  mls v2.4s, v7.4s, v0.4s
  sub v18.4s, v29.4s, v22.4s
  shl v21.4s, v21.4s, #10
  add v26.4s, v8.4s, v2.4s
  ldp q30, q17, [x9, #160]
  mul v16.4s, v9.4s, v30.4s
  sqrdmulh v29.4s, v9.4s, v17.4s
  mul v9.4s, v4.4s, v30.4s
  shl v7.4s, v22.4s, #13
  sqrdmulh v4.4s, v4.4s, v17.4s
  sub v9.4s, v9.4s, v4.4s
  add v18.4s, v18.4s, v7.4s
  sub v17.4s, v8.4s, v2.4s
  ldp q2, q8, [x9, #192]
  mul v22.4s, v6.4s, v2.4s
  sub v3.4s, v3.4s, v31.4s
  mls v16.4s, v29.4s, v0.4s
  mul v30.4s, v20.4s, v2.4s
  sub v2.4s, v27.4s, v16.4s
  sqrdmulh v20.4s, v20.4s, v8.4s
  sub v25.4s, v25.4s, v21.4s
  shl v21.4s, v31.4s, #13
  add v3.4s, v3.4s, v21.4s
  shl v31.4s, v4.4s, #13
  shl v4.4s, v21.4s, #10
  shl v29.4s, v7.4s, #10
  sub v4.4s, v3.4s, v4.4s
  shl v7.4s, v31.4s, #10
  sub v3.4s, v19.4s, v23.4s
  add v19.4s, v19.4s, v23.4s
  ldp q21, q23, [x9, #224]
  mls v30.4s, v20.4s, v0.4s
  sqrdmulh v20.4s, v6.4s, v8.4s
  sub v8.4s, v18.4s, v29.4s
  sub v18.4s, v22.4s, v20.4s
  add v29.4s, v9.4s, v31.4s
  shl v20.4s, v20.4s, #13
  sub v6.4s, v19.4s, v8.4s
  add v31.4s, v5.4s, v25.4s
  add v8.4s, v19.4s, v8.4s
  add v19.4s, v24.4s, v28.4s
  sub v22.4s, v5.4s, v25.4s
  sub v5.4s, v19.4s, v4.4s
  sqrdmulh v23.4s, v26.4s, v23.4s
  add v25.4s, v19.4s, v4.4s
  sub v4.4s, v29.4s, v7.4s
  add v7.4s, v18.4s, v20.4s
  sub v29.4s, v24.4s, v28.4s
  ldp q24, q18, [x9, #256]
  sqrdmulh v9.4s, v8.4s, v18.4s
  mul v18.4s, v26.4s, v21.4s
  add v21.4s, v27.4s, v16.4s
  shl v20.4s, v20.4s, #10
  sub v27.4s, v7.4s, v20.4s
  mul v24.4s, v8.4s, v24.4s
  mls v18.4s, v23.4s, v0.4s
  sub v7.4s, v31.4s, v18.4s
  sub v26.4s, v24.4s, v9.4s
  add v20.4s, v29.4s, v30.4s
  add v24.4s, v31.4s, v18.4s
  ldp q28, q19, [x9, #480]
  mul v31.4s, v24.4s, v28.4s
  sqrdmulh v19.4s, v24.4s, v19.4s
  sub v16.4s, v29.4s, v30.4s
  add v30.4s, v1.4s, v4.4s
  ldp q23, q8, [x9, #288]
  shl v18.4s, v9.4s, #13
  mul v29.4s, v30.4s, v23.4s
  shl v24.4s, v18.4s, #10
  add v18.4s, v26.4s, v18.4s
  ldp q28, q23, [x9, #736]
  sub v31.4s, v31.4s, v19.4s
  sub v26.4s, v1.4s, v4.4s
  sub v9.4s, v18.4s, v24.4s
  add v1.4s, v25.4s, v9.4s
  sub v24.4s, v25.4s, v9.4s
  ldp q25, q18, [x9, #352]
  sqrdmulh v30.4s, v30.4s, v8.4s
  shl v8.4s, v30.4s, #13
  ldp q9, q4, [x9, #768]
  sqrdmulh v23.4s, v7.4s, v23.4s
  sqrdmulh v4.4s, v24.4s, v4.4s
  mul v24.4s, v24.4s, v9.4s
  sqrdmulh v18.4s, v17.4s, v18.4s
  shl v9.4s, v19.4s, #13
  sub v30.4s, v29.4s, v30.4s
  mul v29.4s, v17.4s, v25.4s
  add v17.4s, v31.4s, v9.4s
  add v19.4s, v3.4s, v27.4s
  sub v31.4s, v3.4s, v27.4s
  mul v27.4s, v7.4s, v28.4s
  ldp q7, q25, [x9, #512]
  add v30.4s, v30.4s, v8.4s
  ldp q28, q3, [x9, #320]
  mul v7.4s, v1.4s, v7.4s
  sub v29.4s, v29.4s, v18.4s
  sqrdmulh v25.4s, v1.4s, v25.4s
  mls v27.4s, v23.4s, v0.4s
  mul v28.4s, v19.4s, v28.4s
  sqrdmulh v19.4s, v19.4s, v3.4s
  shl v9.4s, v9.4s, #10
  sub v23.4s, v24.4s, v4.4s
  sub v9.4s, v17.4s, v9.4s
  mls v7.4s, v25.4s, v0.4s
  stp q9, q7, [x6]
  shl v1.4s, v4.4s, #13
  add v17.4s, v23.4s, v1.4s
  shl v3.4s, v8.4s, #10
  sub v30.4s, v30.4s, v3.4s
  ldp q23, q24, [x9, #896]
  ldp q8, q25, [x9, #800]
  shl v9.4s, v1.4s, #10
  sub v3.4s, v17.4s, v9.4s
  sub v4.4s, v21.4s, v30.4s
  stp q27, q3, [x6, #128]
  mul v8.4s, v4.4s, v8.4s
  mls v28.4s, v19.4s, v0.4s
  ldp q27, q17, [x9, #448]
  mul v9.4s, v31.4s, v27.4s
  add v27.4s, v20.4s, v28.4s
  sqrdmulh v1.4s, v4.4s, v25.4s
  shl v3.4s, v1.4s, #13
  ldp q25, q4, [x9, #544]
  add v30.4s, v21.4s, v30.4s
  sub v1.4s, v8.4s, v1.4s
  ldp q7, q19, [x9, #576]
  sqrdmulh v19.4s, v27.4s, v19.4s
  sqrdmulh v21.4s, v30.4s, v4.4s
  mul v25.4s, v30.4s, v25.4s
  sqrdmulh v30.4s, v31.4s, v17.4s
  mul v17.4s, v27.4s, v7.4s
  shl v8.4s, v18.4s, #13
  sub v20.4s, v20.4s, v28.4s
  ldp q28, q4, [x9, #832]
  mul v31.4s, v20.4s, v28.4s
  add v29.4s, v29.4s, v8.4s
  sub v9.4s, v9.4s, v30.4s
  sqrdmulh v27.4s, v20.4s, v4.4s
  ldp q28, q18, [x9, #416]
  mls v31.4s, v27.4s, v0.4s
  mul v28.4s, v26.4s, v28.4s
  mls v25.4s, v21.4s, v0.4s
  sqrdmulh v21.4s, v26.4s, v18.4s
  add v27.4s, v1.4s, v3.4s
  mls v28.4s, v21.4s, v0.4s
  ldp q20, q21, [x9, #384]
  add x7, x7, #64
  shl v7.4s, v19.4s, #13
  sub v17.4s, v17.4s, v19.4s
  add v17.4s, v17.4s, v7.4s
  shl v18.4s, v30.4s, #13
  add v26.4s, v9.4s, v18.4s
  shl v30.4s, v7.4s, #10
  shl v19.4s, v18.4s, #10
  mul v20.4s, v6.4s, v20.4s
  shl v9.4s, v8.4s, #10
  add v7.4s, v2.4s, v28.4s
  sqrdmulh v1.4s, v6.4s, v21.4s
  shl v4.4s, v1.4s, #13
  shl v8.4s, v4.4s, #10
  sub v18.4s, v20.4s, v1.4s
  sub v19.4s, v26.4s, v19.4s
  sub v26.4s, v16.4s, v19.4s
  sub v21.4s, v29.4s, v9.4s
  add v18.4s, v18.4s, v4.4s
  shl v29.4s, v3.4s, #10
  sub v29.4s, v27.4s, v29.4s
  add v4.4s, v22.4s, v21.4s
  ldp q9, q6, [x9, #672]
  mul v9.4s, v7.4s, v9.4s
  sub v27.4s, v22.4s, v21.4s
  ldp q22, q1, [x9, #864]
  sqrdmulh v20.4s, v27.4s, v1.4s
  stp q29, q31, [x6, #160]
  ldp q3, q31, [x9, #608]
  sqrdmulh v29.4s, v7.4s, v6.4s
  mul v6.4s, v27.4s, v22.4s
  sub v6.4s, v6.4s, v20.4s
  ldp q27, q21, [x9, #960]
  sub v22.4s, v18.4s, v8.4s
  add v18.4s, v5.4s, v22.4s
  sub v5.4s, v5.4s, v22.4s
  sqrdmulh v7.4s, v26.4s, v21.4s
  shl v21.4s, v7.4s, #13
  sub v28.4s, v2.4s, v28.4s
  shl v2.4s, v20.4s, #13
  mul v1.4s, v5.4s, v23.4s
  mul v26.4s, v26.4s, v27.4s
  sub v22.4s, v9.4s, v29.4s
  sub v30.4s, v17.4s, v30.4s
  add v17.4s, v16.4s, v19.4s
  ldp q19, q8, [x9, #928]
  sqrdmulh v5.4s, v5.4s, v24.4s
  mul v23.4s, v4.4s, v3.4s
  shl v27.4s, v5.4s, #13
  shl v20.4s, v2.4s, #10
  add v9.4s, v6.4s, v2.4s
  shl v24.4s, v27.4s, #10
  stp q25, q30, [x6, #32]
  sqrdmulh v25.4s, v28.4s, v8.4s
  sqrdmulh v30.4s, v4.4s, v31.4s
  sub v31.4s, v26.4s, v7.4s
  ldp q8, q16, [x9, #640]
  shl v29.4s, v29.4s, #13
  add v4.4s, v31.4s, v21.4s
  ldp q2, q7, [x9, #704]
  add v22.4s, v22.4s, v29.4s
  sqrdmulh v16.4s, v18.4s, v16.4s
  mul v8.4s, v18.4s, v8.4s
  sub v31.4s, v1.4s, v5.4s
  mls v23.4s, v30.4s, v0.4s
  shl v3.4s, v29.4s, #10
  add x9, x9, #992
  shl v18.4s, v21.4s, #10
  mls v8.4s, v16.4s, v0.4s
  sub v26.4s, v22.4s, v3.4s
  sqrdmulh v5.4s, v17.4s, v7.4s
  add v29.4s, v31.4s, v27.4s
  mul v30.4s, v17.4s, v2.4s
  stp q23, q8, [x6, #64]
  mul v27.4s, v28.4s, v19.4s
  mls v27.4s, v25.4s, v0.4s
  sub v23.4s, v9.4s, v20.4s
  sub v21.4s, v29.4s, v24.4s
  sub v3.4s, v4.4s, v18.4s
  mls v30.4s, v5.4s, v0.4s
  stp q26, q30, [x6, #96]
  stp q27, q3, [x6, #224]
  stp q23, q21, [x6, #192]
  add x6, x6, #256
  subs x10, x10, #1
  b.ne Lfastpq_dsa_row_tail_neon_loop1
  ret
FASTP_END fastpq_dsa_row_tail_neon

FASTP_TEXT fastpq_dsa_row_tail_with_neon
/* The layers on b4..b7 and the twist, from x7 to x6 + 256 (b2, b3) + 16 (b4..b7). The results are bounded by 0.54 q in absolute value. Each loop iteration has 4 rounds of the job. */
  .p2align 6
FASTP_STATIC fastpq_dsa_row_tail_with_neon
  FASTP_ADR x9, Ldsa_neon_twist
  movz x10, #4
  movz w8, #57345
  movk w8, #127, lsl #16
  dup v0.4s, w8
  .p2align 4
Lfastpq_dsa_row_tail_with_neon_loop1:
  ldp q21, q31, [x7, #768]
  ldp q24, q5, [x9]
  sqrdmulh v12.4s, v31.4s, v5.4s
  eor x15, x25, x22, ror #63
  ldp q11, q7, [x7, #800]
  ldp q9, q1, [x7]
  ldr x29, [x19, #208]
  ldp q4, q10, [x7, #256]
  ldr x28, [x19, #352]
  mul v28.4s, v4.4s, v24.4s
  eor x11, x26, x23, ror #63
  ldr x27, [x19, #304]
  eor x12, x22, x24, ror #63
  ldr x16, [x19, #256]
  eor x17, x12, x16, ror #19
  shl v8.4s, v12.4s, #13
  ldr x4, [x19, #400]
  sqrdmulh v16.4s, v11.4s, v5.4s
  shl v2.4s, v16.4s, #13
  shl v20.4s, v2.4s, #10
  eor x4, x15, x4, ror #9
  mul v29.4s, v11.4s, v24.4s
  sub v25.4s, v29.4s, v16.4s
  mul v11.4s, v21.4s, v24.4s
  eor x13, x23, x25, ror #63
  eor x16, x13, x27, ror #46
  eor x14, x24, x26, ror #63
  eor x5, x14, x28, ror #37
  bic x28, x5, x16, ror #42
  mul v30.4s, v10.4s, v24.4s
  bic x8, x16, x17, ror #63
  eor x29, x11, x29
  eor x8, x29, x8, ror #21
  ldr x27, [x21]
  eor x27, x8, x27
  eor x28, x28, x17, ror #41
  stp x27, x28, [x20]
  bic x8, x4, x5, ror #57
  eor x16, x8, x16, ror #35
  bic x8, x17, x29, ror #44
  ror x24, x16, #50
  ldp q22, q17, [x7, #288]
  mul v18.4s, v31.4s, v24.4s
  ldr x17, [x19, #232]
  mov x22, x27
  eor x27, x8, x4, ror #30
  str x27, [x20, #32]
  sqrdmulh v29.4s, v10.4s, v5.4s
  ldr x8, [x19, #288]
  bic x4, x29, x4, ror #50
  sub v12.4s, v18.4s, v12.4s
  add v16.4s, v12.4s, v8.4s
  sqrdmulh v31.4s, v21.4s, v5.4s
  eor x17, x14, x17
  sqrdmulh v26.4s, v17.4s, v5.4s
  ror x23, x28, #43
  eor x29, x4, x5, ror #43
  mls v30.4s, v29.4s, v0.4s
  ldr x5, [x19, #384]
  ror x26, x27, #20
  stp x16, x29, [x20, #16]
  eor x16, x11, x8, ror #39
  add v6.4s, v25.4s, v2.4s
  mov x25, x29
  sub v2.4s, v6.4s, v20.4s
  sqrdmulh v4.4s, v4.4s, v5.4s
  shl v23.4s, v8.4s, #10
  ldp q27, q18, [x7, #512]
  ldp q8, q25, [x7, #544]
  ldr x29, [x19, #336]
  eor x8, x12, x29, ror #49
  ldr x27, [x19, #280]
  eor x28, x15, x27, ror #44
  add v10.4s, v8.4s, v2.4s
  sqrdmulh v19.4s, v22.4s, v5.4s
  eor x5, x13, x5, ror #62
  bic x27, x16, x28, ror #47
  sqrdmulh v3.4s, v7.4s, v5.4s
  mul v7.4s, v7.4s, v24.4s
  bic x29, x8, x16, ror #42
  sub v21.4s, v11.4s, v31.4s
  shl v12.4s, v3.4s, #13
  mul v20.4s, v17.4s, v24.4s
  mul v29.4s, v22.4s, v24.4s
  shl v6.4s, v12.4s, #10
  bic x4, x28, x17, ror #56
  eor x28, x29, x28, ror #25
  eor x23, x23, x28, ror #19
  eor x29, x27, x17, ror #39
  eor x22, x22, x29, ror #61
  stp x29, x28, [x20, #40]
  bic x27, x5, x8, ror #16
  eor x27, x27, x16, ror #58
  add v22.4s, v1.4s, v30.4s
  sub v17.4s, v1.4s, v30.4s
  bic x28, x17, x5, ror #31
  eor x4, x4, x5, ror #23
  ldr x16, [x19, #216]
  eor x17, x12, x16, ror #43
  eor x5, x28, x8, ror #47
  eor x26, x26, x4, ror #44
  ldr x29, [x19, #312]
  eor x16, x14, x29, ror #63
  ldr x29, [x19, #264]
  eor x24, x24, x27, ror #3
  sub v7.4s, v7.4s, v3.4s
  shl v24.4s, v31.4s, #13
  shl v5.4s, v24.4s, #10
  mls v28.4s, v4.4s, v0.4s
  add v7.4s, v7.4s, v12.4s
  ldr x28, [x19, #360]
  eor x8, x15, x28, ror #28
  ldr x28, [x19, #368]
  sub v16.4s, v16.4s, v23.4s
  stp x27, x5, [x20, #56]
  sub v31.4s, v18.4s, v16.4s
  str x4, [x20, #72]
  eor x4, x11, x28, ror #25
  bic x27, x17, x4, ror #47
  eor x27, x27, x8, ror #57
  eor x25, x25, x5, ror #36
  eor x5, x13, x29, ror #3
  bic x28, x16, x5, ror #19
  bic x29, x8, x16, ror #47
  bic x8, x4, x8, ror #10
  eor x28, x28, x17, ror #24
  eor x8, x8, x16, ror #57
  eor x22, x22, x28, ror #39
  ldp q1, q4, [x7, #32]
  ldp q12, q3, [x9, #32]
  mls v29.4s, v19.4s, v0.4s
  add v21.4s, v21.4s, v24.4s
  sub v6.4s, v7.4s, v6.4s
  bic x17, x5, x17, ror #5
  mul v7.4s, v10.4s, v12.4s
  sub v19.4s, v21.4s, v5.4s
  eor x29, x29, x5, ror #2
  stp x28, x29, [x20, #80]
  add v5.4s, v27.4s, v19.4s
  ldr x5, [x19, #240]
  ldr x28, [x19, #248]
  ldr x16, [x19, #392]
  sub v23.4s, v8.4s, v2.4s
  eor x4, x17, x4, ror #52
  sub v8.4s, v27.4s, v19.4s
  eor x26, x26, x4, ror #58
  eor x28, x11, x28, ror #61
  eor x25, x25, x27, ror #63
  eor x17, x15, x5, ror #20
  mls v20.4s, v26.4s, v0.4s
  sqrdmulh v10.4s, v10.4s, v3.4s
  stp x8, x27, [x20, #96]
  add v21.4s, v25.4s, v6.4s
  mul v11.4s, v21.4s, v12.4s
  ldr x27, [x19, #344]
  sub v19.4s, v1.4s, v29.4s
  str x4, [x20, #112]
  ldr x4, [x19, #296]
  eor x5, x14, x16, ror #2
  add v16.4s, v18.4s, v16.4s
  eor x24, x24, x8, ror #46
  eor x8, x13, x27, ror #8
  mul v26.4s, v16.4s, v12.4s
  mul v30.4s, v5.4s, v12.4s
  sub v12.4s, v9.4s, v28.4s
  add v27.4s, v4.4s, v20.4s
  eor x16, x12, x4, ror #56
  sub v2.4s, v4.4s, v20.4s
  bic x4, x28, x17, ror #9
  sub v4.4s, v7.4s, v10.4s
  bic x27, x8, x16, ror #5
  sub v7.4s, v25.4s, v6.4s
  eor x4, x4, x5, ror #44
  eor x23, x23, x29, ror #56
  sqrdmulh v5.4s, v5.4s, v3.4s
  eor x27, x27, x28, ror #43
  eor x26, x26, x4, ror #28
  bic x29, x16, x28, ror #38
  eor x29, x29, x17, ror #47
  ldp q6, q24, [x9, #64]
  stp x29, x27, [x20, #120]
  eor x23, x23, x27, ror #49
  add v20.4s, v1.4s, v29.4s
  bic x27, x5, x8, ror #41
  sqrdmulh v16.4s, v16.4s, v3.4s
  bic x17, x17, x5, ror #35
  ldr x5, [x19, #224]
  eor x28, x17, x8, ror #12
  sqrdmulh v21.4s, v21.4s, v3.4s
  eor x25, x25, x28, ror #37
  ldr x8, [x19, #320]
  add v18.4s, v9.4s, v28.4s
  sub v26.4s, v26.4s, v16.4s
  sqrdmulh v28.4s, v23.4s, v24.4s
  eor x22, x22, x29, ror #54
  str x4, [x20, #152]
  eor x17, x13, x5, ror #50
  eor x27, x27, x16, ror #46
  eor x24, x24, x27, ror #8
  stp x27, x28, [x20, #136]
  ldr x28, [x19, #376]
  eor x4, x12, x28, ror #23
  bic x16, x17, x4, ror #60
  shl v9.4s, v10.4s, #13
  ldr x28, [x19, #328]
  mls v30.4s, v5.4s, v0.4s
  add v5.4s, v4.4s, v9.4s
  ldr x5, [x19, #272]
  eor x8, x15, x8, ror #58
  eor x12, x14, x5, ror #36
  eor x11, x11, x28, ror #54
  eor x16, x16, x11, ror #21
  bic x13, x11, x8, ror #2
  eor x25, x25, x16, ror #2
  mls v11.4s, v21.4s, v0.4s
  shl v21.4s, v16.4s, #13
  add v29.4s, v26.4s, v21.4s
  ldr x15, [x20, #96]
  sub v4.4s, v18.4s, v30.4s
  eor x27, x13, x12, ror #50
  sqrdmulh v26.4s, v7.4s, v24.4s
  bic x11, x4, x11, ror #25
  bic x14, x12, x17, ror #57
  bic x28, x8, x12, ror #48
  eor x11, x11, x8, ror #27
  eor x24, x24, x11, ror #62
  stp x11, x16, [x20, #176]
  eor x23, x23, x27, ror #23
  eor x13, x23, x25, ror #63
  ldr x5, [x20, #144]
  ldr x8, [x20]
  eor x28, x28, x17, ror #41
  eor x22, x22, x28, ror #25
  add v10.4s, v18.4s, v30.4s
  sqrdmulh v30.4s, v8.4s, v24.4s
  eor x11, x22, x24, ror #63
  sqrdmulh v1.4s, v31.4s, v24.4s
  eor x12, x13, x15, ror #46
  eor x29, x14, x4, ror #53
  eor x26, x26, x29, ror #9
  eor x14, x24, x26, ror #63
  eor x4, x14, x5, ror #37
  str x29, [x20, #192]
  sub v3.4s, v27.4s, v11.4s
  ldr x17, [x20, #48]
  mul v23.4s, v23.4s, v6.4s
  shl v18.4s, v30.4s, #13
  shl v9.4s, v9.4s, #10
  sub v25.4s, v5.4s, v9.4s
  eor x16, x25, x22, ror #63
  eor x15, x26, x23, ror #63
  stp x28, x27, [x20, #160]
  eor x28, x11, x17, ror #19
  shl v21.4s, v21.4s, #10
  mul v16.4s, v31.4s, v6.4s
  ldr x5, [x20, #192]
  mls v16.4s, v1.4s, v0.4s
  eor x17, x15, x8
  shl v24.4s, v18.4s, #10
  eor x5, x16, x5, ror #9
  add v9.4s, v17.4s, v16.4s
  bic x8, x28, x17, ror #44
  bic x27, x12, x28, ror #63
  eor x27, x17, x27, ror #21
  bic x29, x4, x12, ror #42
  eor x28, x29, x28, ror #41
  sub v29.4s, v29.4s, v21.4s
  add v21.4s, v22.4s, v29.4s
  bic x29, x5, x4, ror #57
  eor x12, x29, x12, ror #35
  bic x29, x17, x5, ror #50
  ldr x17, [x21, #8]
  eor x27, x27, x17
  stp x27, x28, [x19, #208]
  mul v5.4s, v8.4s, v6.4s
  mov x22, x27
  eor x27, x29, x4, ror #43
  ldr x17, [x20, #176]
  mul v31.4s, v7.4s, v6.4s
  mls v31.4s, v26.4s, v0.4s
  ror x23, x28, #43
  stp x12, x27, [x19, #224]
  ror x24, x12, #50
  add v1.4s, v27.4s, v11.4s
  eor x29, x13, x17, ror #62
  mov x25, x27
  sub v23.4s, v23.4s, v28.4s
  ldr x4, [x20, #128]
  sub v27.4s, v22.4s, v29.4s
  ldp q11, q8, [x9, #96]
  sqrdmulh v22.4s, v21.4s, v8.4s
  eor x8, x8, x5, ror #30
  mul v21.4s, v21.4s, v11.4s
  eor x28, x11, x4, ror #49
  sqrdmulh v8.4s, v1.4s, v8.4s
  shl v28.4s, v28.4s, #13
  sub v6.4s, v17.4s, v16.4s
  ldp q7, q17, [x9, #128]
  ldr x17, [x20, #80]
  str x8, [x19, #240]
  sub v26.4s, v2.4s, v31.4s
  ldr x27, [x20, #24]
  ror x26, x8, #20
  ldr x8, [x20, #72]
  eor x5, x14, x27
  eor x27, x15, x17, ror #39
  bic x12, x5, x29, ror #31
  add v29.4s, v20.4s, v25.4s
  eor x12, x12, x28, ror #47
  bic x4, x29, x28, ror #16
  mul v1.4s, v1.4s, v11.4s
  mls v1.4s, v8.4s, v0.4s
  bic x28, x28, x27, ror #42
  eor x8, x16, x8, ror #44
  sub v5.4s, v5.4s, v30.4s
  sqrdmulh v11.4s, v9.4s, v17.4s
  bic x17, x27, x8, ror #47
  add v31.4s, v2.4s, v31.4s
  eor x17, x17, x5, ror #39
  bic x5, x8, x5, ror #56
  eor x25, x25, x12, ror #36
  eor x4, x4, x27, ror #58
  eor x27, x28, x8, ror #25
  add v18.4s, v5.4s, v18.4s
  shl v5.4s, v22.4s, #13
  eor x29, x5, x29, ror #23
  ldr x8, [x20, #8]
  str x29, [x19, #280]
  eor x23, x23, x27, ror #19
  sub v25.4s, v20.4s, v25.4s
  ldr x28, [x20, #152]
  stp x17, x27, [x19, #248]
  sub v21.4s, v21.4s, v22.4s
  add v2.4s, v23.4s, v28.4s
  ldp q22, q23, [x9, #192]
  sub v18.4s, v18.4s, v24.4s
  ldr x27, [x20, #104]
  sqrdmulh v30.4s, v31.4s, v17.4s
  ldr x5, [x20, #160]
  add v24.4s, v29.4s, v1.4s
  eor x5, x15, x5, ror #25
  stp x4, x12, [x19, #264]
  eor x8, x11, x8, ror #43
  sub v1.4s, v29.4s, v1.4s
  mul v29.4s, v26.4s, v22.4s
  eor x27, x14, x27, ror #63
  eor x12, x16, x28, ror #28
  eor x24, x24, x4, ror #3
  shl v28.4s, v28.4s, #10
  eor x22, x22, x17, ror #61
  ldr x17, [x20, #56]
  mul v31.4s, v31.4s, v7.4s
  sub v2.4s, v2.4s, v28.4s
  sub v8.4s, v19.4s, v2.4s
  mul v9.4s, v9.4s, v7.4s
  eor x17, x13, x17, ror #3
  eor x26, x26, x29, ror #44
  bic x29, x5, x12, ror #10
  bic x28, x27, x17, ror #19
  bic x4, x8, x5, ror #47
  eor x4, x4, x12, ror #57
  bic x12, x12, x27, ror #47
  add v20.4s, v19.4s, v2.4s
  eor x27, x29, x27, ror #57
  eor x12, x12, x17, ror #2
  bic x17, x17, x8, ror #5
  eor x5, x17, x5, ror #52
  eor x28, x28, x8, ror #24
  eor x26, x26, x5, ror #58
  eor x22, x22, x28, ror #39
  eor x25, x25, x4, ror #63
  ldr x29, [x20, #136]
  shl v7.4s, v30.4s, #13
  sqrdmulh v26.4s, v26.4s, v23.4s
  str x5, [x19, #320]
  stp x27, x4, [x19, #304]
  eor x23, x23, x12, ror #56
  stp x28, x12, [x19, #288]
  sub v28.4s, v31.4s, v30.4s
  add v28.4s, v28.4s, v7.4s
  add v21.4s, v21.4s, v5.4s
  add v2.4s, v12.4s, v18.4s
  sub v18.4s, v12.4s, v18.4s
  sub v12.4s, v29.4s, v26.4s
  ldr x12, [x20, #32]
  shl v19.4s, v26.4s, #13
  sqrdmulh v17.4s, v6.4s, v23.4s
  ldr x8, [x20, #184]
  ldp q23, q31, [x9, #224]
  ldp q26, q29, [x9, #160]
  mul v16.4s, v3.4s, v26.4s
  shl v5.4s, v5.4s, #10
  sub v21.4s, v21.4s, v5.4s
  ldr x5, [x20, #40]
  eor x24, x24, x27, ror #46
  eor x4, x13, x29, ror #8
  eor x5, x15, x5, ror #61
  ldr x29, [x20, #88]
  eor x17, x14, x8, ror #2
  bic x27, x17, x4, ror #41
  eor x28, x11, x29, ror #56
  bic x29, x28, x5, ror #38
  sqrdmulh v5.4s, v3.4s, v29.4s
  sub v3.4s, v9.4s, v11.4s
  shl v30.4s, v7.4s, #10
  mul v7.4s, v27.4s, v26.4s
  sqrdmulh v29.4s, v27.4s, v29.4s
  shl v11.4s, v11.4s, #13
  eor x8, x16, x12, ror #20
  eor x12, x27, x28, ror #46
  bic x27, x8, x17, ror #35
  eor x29, x29, x8, ror #47
  sqrdmulh v31.4s, v24.4s, v31.4s
  eor x27, x27, x4, ror #12
  stp x12, x27, [x19, #344]
  bic x4, x4, x28, ror #5
  sub v16.4s, v16.4s, v5.4s
  eor x4, x4, x5, ror #43
  sub v28.4s, v28.4s, v30.4s
  stp x29, x4, [x19, #328]
  eor x24, x24, x12, ror #8
  ldr x28, [x20, #168]
  shl v26.4s, v5.4s, #13
  add v16.4s, v16.4s, v26.4s
  shl v30.4s, v26.4s, #10
  ldr x12, [x20, #64]
  sub v26.4s, v20.4s, v28.4s
  bic x5, x5, x8, ror #9
  add v9.4s, v20.4s, v28.4s
  eor x25, x25, x27, ror #37
  eor x23, x23, x4, ror #49
  shl v27.4s, v19.4s, #10
  eor x22, x22, x29, ror #54
  ldr x8, [x20, #16]
  ldr x4, [x20, #112]
  add v12.4s, v12.4s, v19.4s
  eor x14, x14, x12, ror #36
  eor x11, x11, x28, ror #23
  eor x29, x16, x4, ror #58
  bic x4, x29, x14, ror #48
  ldr x16, [x20, #120]
  mul v23.4s, v24.4s, v23.4s
  eor x13, x13, x8, ror #50
  bic x8, x14, x13, ror #57
  mls v7.4s, v29.4s, v0.4s
  eor x15, x15, x16, ror #54
  bic x12, x11, x15, ror #25
  eor x16, x12, x29, ror #27
  mul v20.4s, v6.4s, v22.4s
  ldp q6, q24, [x9, #480]
  bic x12, x15, x29, ror #2
  add v22.4s, v3.4s, v11.4s
  ldr x27, [x19, #352]
  ldp q19, q29, [x9, #256]
  eor x5, x5, x17, ror #44
  sub v27.4s, v12.4s, v27.4s
  eor x26, x26, x5, ror #28
  mls v23.4s, v31.4s, v0.4s
  eor x4, x4, x13, ror #41
  eor x29, x8, x11, ror #53
  ldr x28, [x19, #208]
  bic x8, x13, x11, ror #60
  eor x17, x8, x15, ror #21
  ldp q12, q28, [x9, #288]
  eor x26, x26, x29, ror #9
  shl v5.4s, v11.4s, #10
  mls v20.4s, v17.4s, v0.4s
  add v31.4s, v4.4s, v7.4s
  mul v11.4s, v9.4s, v19.4s
  eor x22, x22, x4, ror #25
  add v19.4s, v8.4s, v27.4s
  eor x15, x12, x14, ror #50
  eor x25, x25, x17, ror #2
  stp x4, x15, [x19, #368]
  eor x23, x23, x15, ror #23
  eor x4, x26, x23, ror #63
  sub v3.4s, v8.4s, v27.4s
  sqrdmulh v8.4s, v9.4s, v29.4s
  shl v9.4s, v8.4s, #13
  sub v22.4s, v22.4s, v5.4s
  stp x16, x17, [x19, #384]
  sub v27.4s, v16.4s, v30.4s
  eor x24, x24, x16, ror #62
  sub v5.4s, v2.4s, v22.4s
  str x5, [x19, #360]
  add v16.4s, v10.4s, v21.4s
  add v29.4s, v16.4s, v23.4s
  add v30.4s, v25.4s, v27.4s
  eor x13, x22, x24, ror #63
  ldr x11, [x19, #304]
  str x29, [x19, #400]
  eor x8, x4, x28
  ldr x17, [x19, #400]
  eor x14, x24, x26, ror #63
  mul v6.4s, v29.4s, v6.4s
  eor x5, x14, x27, ror #37
  mul v12.4s, v30.4s, v12.4s
  ldr x16, [x19, #256]
  eor x29, x13, x16, ror #19
  eor x15, x25, x22, ror #63
  eor x28, x15, x17, ror #9
  sqrdmulh v29.4s, v29.4s, v24.4s
  add v17.4s, v2.4s, v22.4s
  eor x12, x23, x25, ror #63
  sub v22.4s, v10.4s, v21.4s
  eor x11, x12, x11, ror #46
  bic x27, x11, x29, ror #63
  sub v2.4s, v4.4s, v7.4s
  sub v16.4s, v16.4s, v23.4s
  sqrdmulh v23.4s, v30.4s, v28.4s
  eor x27, x8, x27, ror #21
  sub v28.4s, v25.4s, v27.4s
  ldp q25, q10, [x9, #320]
  bic x17, x28, x5, ror #57
  eor x17, x17, x11, ror #35
  bic x11, x5, x11, ror #42
  bic x16, x29, x8, ror #44
  eor x29, x11, x29, ror #41
  eor x16, x16, x28, ror #30
  ldr x11, [x19, #280]
  bic x8, x8, x28, ror #50
  eor x5, x8, x5, ror #43
  sub v12.4s, v12.4s, v23.4s
  ror x24, x17, #50
  stp x17, x5, [x20, #16]
  ldp q7, q21, [x9, #352]
  ror x26, x16, #20
  sub v8.4s, v11.4s, v8.4s
  add v11.4s, v8.4s, v9.4s
  ror x23, x29, #43
  ldr x17, [x21, #16]
  sub v24.4s, v18.4s, v20.4s
  shl v30.4s, v23.4s, #13
  eor x8, x27, x17
  ldr x28, [x19, #384]
  mov x25, x5
  add v4.4s, v18.4s, v20.4s
  stp x8, x29, [x20]
  mov x22, x8
  ldr x29, [x19, #232]
  ldp q18, q20, [x9, #736]
  eor x27, x12, x28, ror #62
  eor x17, x15, x11, ror #44
  mul v8.4s, v19.4s, v25.4s
  mul v7.4s, v1.4s, v7.4s
  ldr x8, [x19, #336]
  ldr x11, [x19, #288]
  eor x11, x4, x11, ror #39
  bic x28, x11, x17, ror #47
  eor x5, x13, x8, ror #49
  sqrdmulh v10.4s, v19.4s, v10.4s
  eor x8, x14, x29
  sqrdmulh v25.4s, v16.4s, v20.4s
  shl v27.4s, v9.4s, #10
  add v23.4s, v12.4s, v30.4s
  bic x29, x5, x11, ror #42
  eor x29, x29, x17, ror #25
  str x16, [x20, #32]
  eor x28, x28, x8, ror #39
  eor x22, x22, x28, ror #61
  mul v18.4s, v16.4s, v18.4s
  eor x23, x23, x29, ror #19
  stp x28, x29, [x20, #40]
  shl v20.4s, v30.4s, #10
  mls v8.4s, v10.4s, v0.4s
  ldr x16, [x19, #312]
  bic x17, x17, x8, ror #56
  bic x29, x8, x27, ror #31
  eor x8, x29, x5, ror #47
  eor x17, x17, x27, ror #23
  eor x25, x25, x8, ror #36
  str x17, [x20, #72]
  sub v30.4s, v6.4s, v29.4s
  sub v16.4s, v11.4s, v27.4s
  shl v27.4s, v29.4s, #13
  bic x27, x27, x5, ror #16
  add v12.4s, v30.4s, v27.4s
  eor x5, x27, x11, ror #58
  shl v9.4s, v27.4s, #10
  eor x11, x14, x16, ror #63
  stp x5, x8, [x20, #56]
  eor x26, x26, x17, ror #44
  mls v18.4s, v25.4s, v0.4s
  ldp q19, q27, [x9, #512]
  sub v30.4s, v23.4s, v20.4s
  sub v29.4s, v17.4s, v16.4s
  sub v23.4s, v31.4s, v30.4s
  eor x24, x24, x5, ror #3
  ldr x28, [x19, #360]
  eor x5, x15, x28, ror #28
  ldp q10, q6, [x9, #768]
  add v20.4s, v17.4s, v16.4s
  ldr x16, [x19, #264]
  ldr x8, [x19, #216]
  sqrdmulh v6.4s, v29.4s, v6.4s
  mul v19.4s, v20.4s, v19.4s
  bic x29, x5, x11, ror #47
  ldr x17, [x19, #368]
  eor x28, x4, x17, ror #25
  eor x8, x13, x8, ror #43
  eor x17, x12, x16, ror #3
  bic x27, x11, x17, ror #19
  eor x29, x29, x17, ror #2
  bic x16, x17, x8, ror #5
  eor x16, x16, x28, ror #52
  eor x17, x27, x8, ror #24
  bic x27, x28, x5, ror #10
  mul v11.4s, v29.4s, v10.4s
  bic x28, x8, x28, ror #47
  eor x27, x27, x11, ror #57
  stp x17, x29, [x20, #80]
  sub v29.4s, v11.4s, v6.4s
  shl v10.4s, v6.4s, #13
  eor x28, x28, x5, ror #57
  eor x22, x22, x17, ror #39
  ldr x8, [x19, #248]
  eor x26, x26, x16, ror #58
  str x16, [x20, #112]
  add v29.4s, v29.4s, v10.4s
  ldr x17, [x19, #296]
  eor x23, x23, x29, ror #56
  sqrdmulh v21.4s, v1.4s, v21.4s
  sub v17.4s, v12.4s, v9.4s
  sub v7.4s, v7.4s, v21.4s
  ldr x16, [x19, #392]
  sqrdmulh v27.4s, v20.4s, v27.4s
  eor x16, x14, x16, ror #2
  shl v6.4s, v10.4s, #10
  sub v20.4s, v29.4s, v6.4s
  stp q18, q20, [x6, #128]
  ldp q18, q10, [x9, #800]
  ldr x5, [x19, #344]
  eor x25, x25, x28, ror #63
  sqrdmulh v1.4s, v23.4s, v10.4s
  eor x11, x13, x17, ror #56
  shl v12.4s, v21.4s, #13
  eor x24, x24, x27, ror #46
  ldp q25, q10, [x9, #576]
  eor x5, x12, x5, ror #8
  bic x29, x5, x11, ror #5
  sub v29.4s, v4.4s, v8.4s
  eor x17, x4, x8, ror #61
  ldr x8, [x19, #240]
  add v6.4s, v4.4s, v8.4s
  add v11.4s, v31.4s, v30.4s
  ldp q4, q20, [x9, #832]
  stp x27, x28, [x20, #96]
  bic x28, x11, x17, ror #38
  eor x29, x29, x17, ror #43
  eor x23, x23, x29, ror #49
  bic x27, x16, x5, ror #41
  eor x27, x27, x11, ror #46
  eor x24, x24, x27, ror #8
  mls v19.4s, v27.4s, v0.4s
  stp q17, q19, [x6]
  sqrdmulh v21.4s, v29.4s, v20.4s
  eor x8, x15, x8, ror #20
  ldp q30, q17, [x9, #608]
  eor x11, x28, x8, ror #47
  stp x11, x29, [x20, #120]
  bic x17, x17, x8, ror #9
  eor x17, x17, x16, ror #44
  sqrdmulh v9.4s, v6.4s, v10.4s
  shl v20.4s, v9.4s, #13
  ldp q10, q27, [x9, #384]
  add v7.4s, v7.4s, v12.4s
  sqrdmulh v27.4s, v26.4s, v27.4s
  eor x22, x22, x11, ror #54
  mul v8.4s, v23.4s, v18.4s
  ldr x29, [x19, #320]
  eor x29, x15, x29, ror #58
  ldr x28, [x19, #224]
  eor x11, x12, x28, ror #50
  ldr x15, [x19, #376]
  eor x15, x13, x15, ror #23
  bic x28, x11, x15, ror #60
  ldr x12, [x19, #272]
  bic x13, x8, x16, ror #35
  eor x5, x13, x5, ror #12
  eor x14, x14, x12, ror #36
  stp x27, x5, [x20, #136]
  bic x27, x29, x14, ror #48
  bic x13, x14, x11, ror #57
  mul v6.4s, v6.4s, v25.4s
  eor x11, x27, x11, ror #41
  ldr x16, [x19, #328]
  mul v18.4s, v26.4s, v10.4s
  eor x26, x26, x17, ror #28
  ldp q16, q23, [x9, #544]
  mul v16.4s, v11.4s, v16.4s
  shl v25.4s, v1.4s, #13
  sqrdmulh v23.4s, v11.4s, v23.4s
  str x17, [x20, #152]
  shl v31.4s, v25.4s, #10
  eor x22, x22, x11, ror #25
  mul v19.4s, v29.4s, v4.4s
  eor x12, x4, x16, ror #54
  bic x16, x12, x29, ror #2
  bic x27, x15, x12, ror #25
  eor x8, x13, x15, ror #53
  eor x4, x28, x12, ror #21
  eor x25, x25, x5, ror #37
  eor x25, x25, x4, ror #2
  shl v26.4s, v12.4s, #10
  ldr x17, [x21, #24]
  sub v4.4s, v7.4s, v26.4s
  eor x12, x27, x29, ror #27
  add v7.4s, v22.4s, v4.4s
  ldr x27, [x20]
  sub v11.4s, v6.4s, v9.4s
  eor x24, x24, x12, ror #62
  sub v9.4s, v22.4s, v4.4s
  eor x26, x26, x8, ror #9
  ldr x13, [x20, #96]
  ldr x28, [x20, #144]
  mls v16.4s, v23.4s, v0.4s
  eor x14, x16, x14, ror #50
  ldp q22, q12, [x9, #416]
  eor x23, x23, x14, ror #23
  add v10.4s, v11.4s, v20.4s
  sub v8.4s, v8.4s, v1.4s
  shl v4.4s, v20.4s, #10
  stp x12, x4, [x20, #176]
  ldp q20, q6, [x9, #864]
  mul v26.4s, v9.4s, v20.4s
  ldr x15, [x20, #48]
  str x8, [x20, #192]
  eor x5, x26, x23, ror #63
  sub v11.4s, v10.4s, v4.4s
  sqrdmulh v6.4s, v9.4s, v6.4s
  sqrdmulh v12.4s, v28.4s, v12.4s
  stp x11, x14, [x20, #160]
  eor x11, x23, x25, ror #63
  eor x13, x11, x13, ror #46
  eor x12, x22, x24, ror #63
  add v25.4s, v8.4s, v25.4s
  eor x4, x25, x22, ror #63
  ldr x16, [x20, #192]
  ldp q20, q10, [x9, #448]
  add x21, x21, #32
  eor x15, x12, x15, ror #19
  eor x27, x5, x27
  bic x8, x13, x15, ror #63
  eor x16, x4, x16, ror #9
  eor x8, x27, x8, ror #21
  eor x29, x8, x17
  sub v4.4s, v26.4s, v6.4s
  stp q16, q11, [x6, #32]
  eor x14, x24, x26, ror #63
  sqrdmulh v29.4s, v3.4s, v10.4s
  bic x8, x15, x27, ror #44
  bic x27, x27, x16, ror #50
  eor x8, x8, x16, ror #30
  mov x22, x29
  shl v8.4s, v6.4s, #13
  eor x17, x14, x28, ror #37
  bic x28, x17, x13, ror #42
  eor x15, x28, x15, ror #41
  bic x28, x16, x17, ror #57
  shl v23.4s, v29.4s, #13
  eor x13, x28, x13, ror #35
  ldr x16, [x20, #80]
  mul v1.4s, v3.4s, v20.4s
  sub v3.4s, v1.4s, v29.4s
  ldr x28, [x20, #72]
  stp x29, x15, [x19, #208]
  mls v19.4s, v21.4s, v0.4s
  ror x23, x15, #43
  ror x26, x8, #20
  eor x27, x27, x17, ror #43
  shl v21.4s, v27.4s, #13
  mul v6.4s, v7.4s, v30.4s
  ldr x15, [x20, #176]
  mov x25, x27
  shl v29.4s, v21.4s, #10
  sub v11.4s, v18.4s, v27.4s
  ldr x17, [x20, #128]
  ror x24, x13, #50
  stp x13, x27, [x19, #224]
  ldp q10, q26, [x9, #640]
  eor x13, x5, x16, ror #39
  eor x16, x4, x28, ror #44
  ldr x29, [x20, #24]
  eor x27, x14, x29
  str x8, [x19, #240]
  eor x17, x12, x17, ror #49
  bic x28, x17, x13, ror #42
  bic x29, x13, x16, ror #47
  eor x29, x29, x27, ror #39
  ldr x8, [x20, #152]
  add v27.4s, v11.4s, v21.4s
  sqrdmulh v20.4s, v7.4s, v17.4s
  sub v11.4s, v27.4s, v29.4s
  add v17.4s, v5.4s, v11.4s
  eor x28, x28, x16, ror #25
  eor x23, x23, x28, ror #19
  sub v1.4s, v25.4s, v31.4s
  eor x15, x11, x15, ror #62
  ldp q29, q16, [x9, #896]
  bic x16, x16, x27, ror #56
  eor x22, x22, x29, ror #61
  bic x27, x27, x15, ror #31
  mul v27.4s, v28.4s, v22.4s
  eor x16, x16, x15, ror #23
  mls v27.4s, v12.4s, v0.4s
  add v31.4s, v2.4s, v27.4s
  sub v21.4s, v5.4s, v11.4s
  eor x26, x26, x16, ror #44
  eor x27, x27, x17, ror #47
  ldp q18, q7, [x9, #928]
  str x16, [x19, #280]
  ldr x16, [x20, #8]
  bic x17, x15, x17, ror #16
  ldr x15, [x20, #56]
  eor x13, x17, x13, ror #58
  eor x17, x4, x8, ror #28
  stp x13, x27, [x19, #264]
  ldr x8, [x20, #104]
  stp x29, x28, [x19, #248]
  eor x28, x11, x15, ror #3
  eor x24, x24, x13, ror #3
  eor x13, x14, x8, ror #63
  bic x15, x13, x28, ror #19
  ldp q22, q28, [x9, #672]
  stp q1, q19, [x6, #160]
  eor x25, x25, x27, ror #36
  ldr x27, [x20, #88]
  bic x29, x17, x13, ror #47
  eor x8, x12, x16, ror #43
  eor x15, x15, x8, ror #24
  eor x22, x22, x15, ror #39
  mls v6.4s, v20.4s, v0.4s
  ldp q20, q11, [x9, #704]
  eor x29, x29, x28, ror #2
  bic x28, x28, x8, ror #5
  stp x15, x29, [x19, #288]
  ldr x16, [x20, #160]
  eor x15, x5, x16, ror #25
  bic x16, x15, x17, ror #10
  eor x16, x16, x13, ror #57
  sqrdmulh v1.4s, v17.4s, v26.4s
  bic x13, x8, x15, ror #47
  eor x28, x28, x15, ror #52
  sub v27.4s, v2.4s, v27.4s
  sqrdmulh v16.4s, v21.4s, v16.4s
  shl v30.4s, v8.4s, #10
  eor x17, x13, x17, ror #57
  ldr x8, [x20, #32]
  eor x23, x23, x29, ror #56
  eor x24, x24, x16, ror #46
  eor x13, x12, x27, ror #56
  stp x16, x17, [x19, #304]
  eor x25, x25, x17, ror #63
  mul v5.4s, v17.4s, v10.4s
  mls v5.4s, v1.4s, v0.4s
  ldr x29, [x20, #136]
  stp q6, q5, [x6, #64]
  ldr x16, [x20, #40]
  ldr x15, [x20, #184]
  eor x16, x5, x16, ror #61
  bic x27, x13, x16, ror #38
  eor x26, x26, x28, ror #58
  mul v10.4s, v21.4s, v29.4s
  sqrdmulh v28.4s, v31.4s, v28.4s
  shl v1.4s, v28.4s, #13
  eor x17, x11, x29, ror #8
  bic x29, x17, x13, ror #5
  eor x29, x29, x16, ror #43
  add v3.4s, v3.4s, v23.4s
  eor x8, x4, x8, ror #20
  str x28, [x19, #320]
  eor x28, x27, x8, ror #47
  add v12.4s, v4.4s, v8.4s
  eor x15, x14, x15, ror #2
  bic x27, x8, x15, ror #35
  bic x8, x16, x8, ror #9
  ldp q21, q4, [x9, #960]
  shl v19.4s, v23.4s, #10
  shl v26.4s, v16.4s, #13
  bic x16, x15, x17, ror #41
  eor x13, x16, x13, ror #46
  ldr x16, [x20, #120]
  eor x5, x5, x16, ror #54
  sub v23.4s, v3.4s, v19.4s
  mul v2.4s, v31.4s, v22.4s
  ldr x16, [x20, #64]
  eor x14, x14, x16, ror #36
  ldr x16, [x20, #112]
  sub v28.4s, v2.4s, v28.4s
  add v6.4s, v24.4s, v23.4s
  mul v17.4s, v6.4s, v20.4s
  sub v30.4s, v12.4s, v30.4s
  sub v25.4s, v24.4s, v23.4s
  add x7, x7, #64
  mul v22.4s, v25.4s, v21.4s
  eor x27, x27, x17, ror #12
  sqrdmulh v8.4s, v25.4s, v4.4s
  sub v16.4s, v10.4s, v16.4s
  stp x13, x27, [x19, #344]
  sqrdmulh v10.4s, v6.4s, v11.4s
  mls v17.4s, v10.4s, v0.4s
  eor x22, x22, x28, ror #54
  shl v6.4s, v1.4s, #10
  shl v2.4s, v26.4s, #10
  eor x15, x8, x15, ror #44
  str x15, [x19, #360]
  eor x26, x26, x15, ror #28
  ldr x8, [x20, #16]
  eor x4, x4, x16, ror #58
  shl v31.4s, v8.4s, #13
  shl v23.4s, v31.4s, #10
  bic x15, x4, x14, ror #48
  ldr x16, [x20, #168]
  eor x17, x12, x16, ror #23
  stp x28, x29, [x19, #328]
  add v29.4s, v16.4s, v26.4s
  bic x16, x17, x5, ror #25
  sub v9.4s, v22.4s, v8.4s
  sqrdmulh v4.4s, v27.4s, v7.4s
  eor x23, x23, x29, ror #49
  eor x12, x11, x8, ror #50
  add v21.4s, v9.4s, v31.4s
  eor x11, x16, x4, ror #27
  bic x28, x12, x17, ror #60
  sub v3.4s, v21.4s, v23.4s
  add x9, x9, #992
  bic x29, x5, x4, ror #2
  eor x29, x29, x14, ror #50
  add v24.4s, v28.4s, v1.4s
  mul v5.4s, v27.4s, v18.4s
  eor x24, x24, x13, ror #8
  bic x14, x14, x12, ror #57
  eor x24, x24, x11, ror #62
  eor x8, x15, x12, ror #41
  mls v5.4s, v4.4s, v0.4s
  stp q5, q3, [x6, #224]
  eor x25, x25, x27, ror #37
  eor x16, x28, x5, ror #21
  eor x22, x22, x8, ror #25
  sub v11.4s, v29.4s, v2.4s
  stp q30, q11, [x6, #192]
  stp x11, x16, [x19, #384]
  eor x25, x25, x16, ror #2
  sub v19.4s, v24.4s, v6.4s
  stp q19, q17, [x6, #96]
  eor x5, x14, x17, ror #53
  eor x23, x23, x29, ror #23
  eor x26, x26, x5, ror #9
  str x5, [x19, #400]
  add x6, x6, #256
  stp x8, x29, [x19, #368]
  subs x10, x10, #1
  b.ne Lfastpq_dsa_row_tail_with_neon_loop1
  ret
FASTP_END fastpq_dsa_row_tail_with_neon

FASTP_TEXT fastpq_dsa_products4_neon
/* The sum of 4 products of the polynomials from x7 and x8 on, the last being at x9 and x10, to x6 + 64 (b3..b6) + 32 b2 +
 * 16 b1 with lanes (b0, b7). Sums are below 2^52 and their remainders below 0.95 q. */
  .p2align 6
FASTP_STATIC fastpq_dsa_products4_neon
  add x7, x7, #1024
  ldp q8, q25, [x7, #-1024]
  add x8, x8, #1024
  ldp q3, q30, [x8, #-512]
  ldp q5, q12, [x8, #-1024]
  add x12, x7, #2048
  ldp q26, q19, [x8]
  ldp q29, q14, [x7, #-512]
  smull2 v24.2d, v14.4s, v30.4s
  add x13, x8, #2048
  ldp q0, q13, [x9]
  smull2 v22.2d, v29.4s, v3.4s
  movz x14, #15
  smull v4.2d, v8.2s, v5.2s
  ldp q31, q20, [x9, #512]
  smull v21.2d, v29.2s, v3.2s
  smull v6.2d, v25.2s, v12.2s
  ldp q17, q18, [x7]
  ldp q27, q1, [x13, #-1024]
  add x9, x9, #32
  ldp q29, q11, [x12, #-1024]
  ldp q15, q10, [x7, #512]
  smull v23.2d, v14.2s, v30.2s
  ldp q28, q2, [x8, #512]
  smlal v21.2d, v15.2s, v28.2s
  smull2 v5.2d, v8.4s, v5.4s
  smull2 v7.2d, v25.4s, v12.4s
  smlal v23.2d, v10.2s, v2.2s
  smlal2 v5.2d, v17.4s, v26.4s
  smlal2 v5.2d, v29.4s, v27.4s
  smlal2 v7.2d, v18.4s, v19.4s
  add x8, x8, #32
  FASTP_ADR x11, Ldsa_neon_barrett
  ldr q16, [x11]
  smlal v4.2d, v17.2s, v26.2s
  ldp q12, q26, [x10, #512]
  smlal v4.2d, v29.2s, v27.2s
  smlal2 v24.2d, v10.4s, v2.4s
  ldp q29, q3, [x12, #-512]
  ldp q8, q25, [x13, #-512]
  smlal v21.2d, v29.2s, v8.2s
  smlal2 v24.2d, v3.4s, v25.4s
  smlal2 v24.2d, v20.4s, v26.4s
  ldp q2, q9, [x10]
  smlal v6.2d, v18.2s, v19.2s
  smlal2 v7.2d, v11.4s, v1.4s
  smlal v6.2d, v11.2s, v1.2s
  smlal2 v7.2d, v13.4s, v9.4s
  smlal2 v22.2d, v15.4s, v28.4s
  smlal2 v22.2d, v29.4s, v8.4s
  smlal2 v5.2d, v0.4s, v2.4s
  add x12, x12, #32
  smlal2 v22.2d, v31.4s, v12.4s
  add x13, x13, #32
  smlal v23.2d, v3.2s, v25.2s
  smlal v23.2d, v20.2s, v26.2s
  smlal v21.2d, v31.2s, v12.2s
  smlal v4.2d, v0.2s, v2.2s
  add x7, x7, #32
  add x10, x10, #32
  smlal v6.2d, v13.2s, v9.2s
  .p2align 4
Lfastpq_dsa_products4_neon_loop1:
  uzp1 v8.4s, v7.4s, v24.4s
  uzp1 v14.4s, v5.4s, v22.4s
  rshrn v11.2s, v4.2d, #22
  ldp q13, q30, [x7, #-512]
  rshrn v1.2s, v6.2d, #22
  ldp q20, q9, [x8, #-1024]
  uzp1 v27.4s, v4.4s, v21.4s
  ldp q28, q25, [x7, #-1024]
  smull v4.2d, v28.2s, v20.2s
  rshrn2 v11.4s, v21.2d, #22
  ldp q0, q2, [x8]
  rshrn v12.2s, v5.2d, #22
  rshrn v19.2s, v7.2d, #22
  rshrn2 v19.4s, v24.2d, #22
  rshrn2 v12.4s, v22.2d, #22
  ldp q21, q18, [x8, #-512]
  rshrn2 v1.4s, v23.2d, #22
  ldp q10, q26, [x7, #512]
  sqrdmulh v1.4s, v1.4s, v16.s[1]
  smull2 v22.2d, v13.4s, v21.4s
  sqrdmulh v19.4s, v19.4s, v16.s[1]
  shl v31.4s, v1.4s, #13
  smull2 v7.2d, v25.4s, v9.4s
  shl v15.4s, v19.4s, #13
  sqrdmulh v11.4s, v11.4s, v16.s[1]
  uzp1 v3.4s, v6.4s, v23.4s
  smull v6.2d, v25.2s, v9.2s
  ldp q29, q23, [x7]
  smlal v6.2d, v23.2s, v2.2s
  smull2 v24.2d, v30.4s, v18.4s
  sqrdmulh v25.4s, v12.4s, v16.s[1]
  sub v12.4s, v14.4s, v25.4s
  shl v17.4s, v25.4s, #13
  smlal2 v7.2d, v23.4s, v2.4s
  smull v21.2d, v13.2s, v21.2s
  ldp q13, q25, [x8, #512]
  smull2 v5.2d, v28.4s, v20.4s
  ldp q28, q14, [x9, #512]
  smlal v4.2d, v29.2s, v0.2s
  sub v9.4s, v3.4s, v1.4s
  add v1.4s, v12.4s, v17.4s
  ldp q12, q20, [x12, #-512]
  add v3.4s, v9.4s, v31.4s
  smull v23.2d, v30.2s, v18.2s
  smlal2 v5.2d, v29.4s, v0.4s
  shl v17.4s, v17.4s, #10
  sub v0.4s, v8.4s, v19.4s
  ldp q2, q18, [x12, #-1024]
  sub v29.4s, v27.4s, v11.4s
  ldp q19, q30, [x13, #-1024]
  smlal2 v7.2d, v18.4s, v30.4s
  smlal2 v22.2d, v10.4s, v13.4s
  smlal v4.2d, v2.2s, v19.2s
  smlal2 v5.2d, v2.4s, v19.4s
  ldp q2, q27, [x13, #-512]
  smlal v6.2d, v18.2s, v30.2s
  shl v8.4s, v11.4s, #13
  shl v18.4s, v15.4s, #10
  smlal v21.2d, v10.2s, v13.2s
  smlal2 v24.2d, v26.4s, v25.4s
  add v13.4s, v29.4s, v8.4s
  shl v9.4s, v8.4s, #10
  ldp q30, q8, [x10]
  ldp q11, q10, [x9]
  shl v29.4s, v31.4s, #10
  sub v13.4s, v13.4s, v9.4s
  add x7, x7, #32
  ldp q19, q9, [x10, #512]
  add x8, x8, #32
  smlal v4.2d, v11.2s, v30.2s
  add x13, x13, #32
  add x10, x10, #32
  sub v17.4s, v1.4s, v17.4s
  smlal v21.2d, v12.2s, v2.2s
  smlal v21.2d, v28.2s, v19.2s
  smlal2 v24.2d, v20.4s, v27.4s
  smlal v23.2d, v26.2s, v25.2s
  stp q13, q17, [x6], #32
  smlal v23.2d, v20.2s, v27.2s
  add v13.4s, v0.4s, v15.4s
  smlal v6.2d, v10.2s, v8.2s
  add x9, x9, #32
  smlal2 v7.2d, v10.4s, v8.4s
  smlal v23.2d, v14.2s, v9.2s
  smlal2 v5.2d, v11.4s, v30.4s
  smlal2 v22.2d, v12.4s, v2.4s
  sub v17.4s, v13.4s, v18.4s
  sub v10.4s, v3.4s, v29.4s
  smlal2 v24.2d, v14.4s, v9.4s
  smlal2 v22.2d, v28.4s, v19.4s
  stp q10, q17, [x6], #32
  add x12, x12, #32
  subs x14, x14, #1
  b.ne Lfastpq_dsa_products4_neon_loop1
  rshrn v20.2s, v7.2d, #22
  uzp1 v0.4s, v4.4s, v21.4s
  rshrn v19.2s, v5.2d, #22
  rshrn v10.2s, v6.2d, #22
  rshrn2 v19.4s, v22.2d, #22
  sqrdmulh v30.4s, v19.4s, v16.s[1]
  rshrn2 v20.4s, v24.2d, #22
  rshrn2 v10.4s, v23.2d, #22
  sqrdmulh v28.4s, v10.4s, v16.s[1]
  rshrn v1.2s, v4.2d, #22
  rshrn2 v1.4s, v21.2d, #22
  uzp1 v3.4s, v5.4s, v22.4s
  sub v21.4s, v3.4s, v30.4s
  sqrdmulh v20.4s, v20.4s, v16.s[1]
  uzp1 v3.4s, v7.4s, v24.4s
  sub v22.4s, v3.4s, v20.4s
  sqrdmulh v17.4s, v1.4s, v16.s[1]
  shl v27.4s, v17.4s, #13
  sub v26.4s, v0.4s, v17.4s
  add v9.4s, v26.4s, v27.4s
  uzp1 v23.4s, v6.4s, v23.4s
  shl v4.4s, v27.4s, #10
  sub v26.4s, v23.4s, v28.4s
  sub v4.4s, v9.4s, v4.4s
  shl v18.4s, v20.4s, #13
  shl v10.4s, v28.4s, #13
  add v2.4s, v26.4s, v10.4s
  shl v19.4s, v30.4s, #13
  add v17.4s, v22.4s, v18.4s
  shl v28.4s, v10.4s, #10
  add v6.4s, v21.4s, v19.4s
  shl v16.4s, v18.4s, #10
  sub v29.4s, v2.4s, v28.4s
  shl v0.4s, v19.4s, #10
  sub v22.4s, v6.4s, v0.4s
  stp q4, q22, [x6], #32
  sub v17.4s, v17.4s, v16.4s
  stp q29, q17, [x6], #32
  ret
FASTP_END fastpq_dsa_products4_neon

FASTP_TEXT fastpq_dsa_products5_neon
/* The sum of 5 products of the polynomials from x7 and x8 on, the last being at x9 and x10, to x6 + 64 (b3..b6) + 32 b2 +
 * 16 b1 with lanes (b0, b7). Sums are below 2^52 and their remainders below 0.95 q. */
  .p2align 6
FASTP_STATIC fastpq_dsa_products5_neon
  add x7, x7, #1024
  add x12, x7, #2048
  add x8, x8, #1024
  ldp q16, q9, [x7, #-512]
  ldp q28, q6, [x8, #-1024]
  ldp q2, q10, [x9]
  ldp q29, q0, [x8, #-512]
  ldp q19, q26, [x7, #-1024]
  smull2 v7.2d, v26.4s, v6.4s
  movz x14, #15
  add x13, x8, #2048
  smull2 v24.2d, v9.4s, v0.4s
  smull v23.2d, v9.2s, v0.2s
  ldp q3, q30, [x8]
  ldp q25, q11, [x7]
  smull2 v22.2d, v16.4s, v29.4s
  ldp q1, q20, [x12, #-1024]
  smull v6.2d, v26.2s, v6.2s
  smlal2 v7.2d, v11.4s, v30.4s
  smull v21.2d, v16.2s, v29.2s
  smull v4.2d, v19.2s, v28.2s
  smlal v4.2d, v25.2s, v3.2s
  ldp q16, q9, [x7, #512]
  add x7, x7, #32
  smlal v6.2d, v11.2s, v30.2s
  smull2 v5.2d, v19.4s, v28.4s
  smlal2 v5.2d, v25.4s, v3.4s
  ldp q17, q3, [x10]
  ldp q18, q31, [x8, #512]
  ldp q19, q26, [x13, #-1024]
  smlal v6.2d, v20.2s, v26.2s
  ldp q27, q0, [x12]
  smlal2 v5.2d, v1.4s, v19.4s
  ldp q29, q8, [x13]
  smlal2 v5.2d, v27.4s, v29.4s
  smlal v4.2d, v1.2s, v19.2s
  smlal v4.2d, v27.2s, v29.2s
  ldp q25, q11, [x12, #-512]
  smlal v6.2d, v0.2s, v8.2s
  ldp q28, q29, [x13, #-512]
  smlal v6.2d, v10.2s, v3.2s
  smlal v21.2d, v16.2s, v18.2s
  ldp q1, q19, [x9, #512]
  smlal2 v7.2d, v20.4s, v26.4s
  smlal2 v22.2d, v16.4s, v18.4s
  ldp q27, q26, [x13, #512]
  smlal2 v24.2d, v9.4s, v31.4s
  add x13, x13, #32
  smlal2 v22.2d, v25.4s, v28.4s
  ldp q30, q20, [x12, #512]
  FASTP_ADR x11, Ldsa_neon_barrett
  ldr q16, [x11]
  smlal2 v7.2d, v0.4s, v8.4s
  smlal2 v24.2d, v11.4s, v29.4s
  smlal2 v24.2d, v20.4s, v26.4s
  smlal2 v22.2d, v30.4s, v27.4s
  smlal v21.2d, v25.2s, v28.2s
  add x12, x12, #32
  ldp q0, q28, [x10, #512]
  add x8, x8, #32
  smlal2 v7.2d, v10.4s, v3.4s
  smlal v23.2d, v9.2s, v31.2s
  smlal v21.2d, v30.2s, v27.2s
  smlal v21.2d, v1.2s, v0.2s
  smlal2 v24.2d, v19.4s, v28.4s
  add x10, x10, #32
  smlal v23.2d, v11.2s, v29.2s
  smlal v23.2d, v20.2s, v26.2s
  smlal2 v22.2d, v1.4s, v0.4s
  add x9, x9, #32
  smlal v23.2d, v19.2s, v28.2s
  smlal v4.2d, v2.2s, v17.2s
  smlal2 v5.2d, v2.4s, v17.4s
  .p2align 4
Lfastpq_dsa_products5_neon_loop1:
  ldp q2, q8, [x8, #-512]
  ldp q1, q28, [x7, #-512]
  uzp1 v0.4s, v4.4s, v21.4s
  ldp q20, q29, [x7, #-1024]
  rshrn v31.2s, v5.2d, #22
  rshrn2 v31.4s, v22.2d, #22
  sqrdmulh v30.4s, v31.4s, v16.s[1]
  ldp q18, q3, [x8, #-1024]
  rshrn v31.2s, v7.2d, #22
  ldp q19, q10, [x7]
  uzp1 v25.4s, v5.4s, v22.4s
  sub v25.4s, v25.4s, v30.4s
  smull2 v5.2d, v20.4s, v18.4s
  rshrn v17.2s, v4.2d, #22
  rshrn2 v17.4s, v21.2d, #22
  smull v21.2d, v1.2s, v2.2s
  sqrdmulh v11.4s, v17.4s, v16.s[1]
  smull2 v22.2d, v1.4s, v2.4s
  uzp1 v26.4s, v7.4s, v24.4s
  ldp q7, q9, [x8]
  shl v17.4s, v30.4s, #13
  rshrn2 v31.4s, v24.2d, #22
  smull v4.2d, v20.2s, v18.2s
  smull2 v24.2d, v28.4s, v8.4s
  shl v30.4s, v17.4s, #10
  uzp1 v18.4s, v6.4s, v23.4s
  smlal2 v5.2d, v19.4s, v7.4s
  ldp q27, q20, [x12, #-1024]
  rshrn v1.2s, v6.2d, #22
  smull v6.2d, v29.2s, v3.2s
  rshrn2 v1.4s, v23.2d, #22
  smull v23.2d, v28.2s, v8.2s
  ldp q28, q2, [x7, #512]
  sqrdmulh v8.4s, v1.4s, v16.s[1]
  smlal v4.2d, v19.2s, v7.2s
  ldp q19, q1, [x8, #512]
  sub v18.4s, v18.4s, v8.4s
  smlal2 v24.2d, v2.4s, v1.4s
  smlal v21.2d, v28.2s, v19.2s
  smlal v23.2d, v2.2s, v1.2s
  shl v8.4s, v8.4s, #13
  sub v0.4s, v0.4s, v11.4s
  smull2 v7.2d, v29.4s, v3.4s
  smlal v6.2d, v10.2s, v9.2s
  sqrdmulh v1.4s, v31.4s, v16.s[1]
  sub v26.4s, v26.4s, v1.4s
  smlal2 v7.2d, v10.4s, v9.4s
  ldp q3, q29, [x12, #-512]
  smlal2 v22.2d, v28.4s, v19.4s
  add v25.4s, v25.4s, v17.4s
  ldp q28, q2, [x13, #512]
  ldp q19, q31, [x13, #-512]
  smlal2 v24.2d, v29.4s, v31.4s
  smlal v21.2d, v3.2s, v19.2s
  ldp q17, q10, [x12, #512]
  smlal v23.2d, v29.2s, v31.2s
  sub v9.4s, v25.4s, v30.4s
  add v25.4s, v18.4s, v8.4s
  smlal v21.2d, v17.2s, v28.2s
  smlal2 v24.2d, v10.4s, v2.4s
  ldp q30, q31, [x13, #-1024]
  smlal2 v5.2d, v27.4s, v30.4s
  shl v11.4s, v11.4s, #13
  smlal v23.2d, v10.2s, v2.2s
  add v10.4s, v0.4s, v11.4s
  smlal v6.2d, v20.2s, v31.2s
  shl v29.4s, v1.4s, #13
  smlal2 v22.2d, v3.4s, v19.4s
  shl v1.4s, v8.4s, #10
  ldp q18, q2, [x12]
  smlal v4.2d, v27.2s, v30.2s
  smlal2 v7.2d, v20.4s, v31.4s
  ldp q0, q19, [x13]
  smlal2 v7.2d, v2.4s, v19.4s
  smlal2 v22.2d, v17.4s, v28.4s
  smlal v6.2d, v2.2s, v19.2s
  shl v3.4s, v11.4s, #10
  ldp q11, q8, [x10, #512]
  ldp q17, q27, [x9, #512]
  sub v3.4s, v10.4s, v3.4s
  ldp q2, q10, [x9]
  sub v20.4s, v25.4s, v1.4s
  add v25.4s, v26.4s, v29.4s
  ldp q30, q31, [x10]
  add x9, x9, #32
  add x13, x13, #32
  smlal v4.2d, v18.2s, v0.2s
  smlal v4.2d, v2.2s, v30.2s
  smlal v6.2d, v10.2s, v31.2s
  smlal v21.2d, v17.2s, v11.2s
  add x7, x7, #32
  smlal2 v22.2d, v17.4s, v11.4s
  add x8, x8, #32
  stp q3, q9, [x6], #32
  add x10, x10, #32
  smlal2 v7.2d, v10.4s, v31.4s
  shl v19.4s, v29.4s, #10
  smlal2 v24.2d, v27.4s, v8.4s
  sub v29.4s, v25.4s, v19.4s
  add x12, x12, #32
  smlal v23.2d, v27.2s, v8.2s
  smlal2 v5.2d, v18.4s, v0.4s
  smlal2 v5.2d, v2.4s, v30.4s
  stp q20, q29, [x6], #32
  subs x14, x14, #1
  b.ne Lfastpq_dsa_products5_neon_loop1
  rshrn v20.2s, v7.2d, #22
  uzp1 v0.4s, v4.4s, v21.4s
  rshrn v19.2s, v5.2d, #22
  rshrn v10.2s, v6.2d, #22
  rshrn2 v19.4s, v22.2d, #22
  sqrdmulh v30.4s, v19.4s, v16.s[1]
  rshrn2 v20.4s, v24.2d, #22
  rshrn2 v10.4s, v23.2d, #22
  sqrdmulh v28.4s, v10.4s, v16.s[1]
  rshrn v1.2s, v4.2d, #22
  rshrn2 v1.4s, v21.2d, #22
  uzp1 v3.4s, v5.4s, v22.4s
  sub v21.4s, v3.4s, v30.4s
  sqrdmulh v20.4s, v20.4s, v16.s[1]
  uzp1 v3.4s, v7.4s, v24.4s
  sub v22.4s, v3.4s, v20.4s
  sqrdmulh v17.4s, v1.4s, v16.s[1]
  shl v27.4s, v17.4s, #13
  sub v26.4s, v0.4s, v17.4s
  add v9.4s, v26.4s, v27.4s
  uzp1 v23.4s, v6.4s, v23.4s
  shl v4.4s, v27.4s, #10
  sub v26.4s, v23.4s, v28.4s
  sub v4.4s, v9.4s, v4.4s
  shl v18.4s, v20.4s, #13
  shl v10.4s, v28.4s, #13
  add v2.4s, v26.4s, v10.4s
  shl v19.4s, v30.4s, #13
  add v17.4s, v22.4s, v18.4s
  shl v28.4s, v10.4s, #10
  add v6.4s, v21.4s, v19.4s
  shl v16.4s, v18.4s, #10
  sub v29.4s, v2.4s, v28.4s
  shl v0.4s, v19.4s, #10
  sub v22.4s, v6.4s, v0.4s
  stp q4, q22, [x6], #32
  sub v17.4s, v17.4s, v16.4s
  stp q29, q17, [x6], #32
  ret
FASTP_END fastpq_dsa_products5_neon

FASTP_TEXT fastpq_dsa_products6_neon
/* The sum of 6 products of the polynomials from x7 and x8 on, the last being at x9 and x10, to x6 + 64 (b3..b6) + 32 b2 +
 * 16 b1 with lanes (b0, b7). Sums are below 2^52 and their remainders below 0.95 q. */
  .p2align 6
FASTP_STATIC fastpq_dsa_products6_neon
  add x8, x8, #1024
  add x7, x7, #1024
  ldp q26, q16, [x7, #-512]
  ldp q31, q9, [x8, #-1024]
  ldp q30, q2, [x8]
  ldp q29, q4, [x7, #-1024]
  add x13, x8, #2048
  ldp q0, q23, [x8, #-512]
  smull v6.2d, v4.2s, v9.2s
  ldp q3, q10, [x7]
  add x12, x7, #2048
  smlal v6.2d, v10.2s, v2.2s
  ldp q15, q27, [x13, #-512]
  ldp q19, q1, [x12, #-1024]
  ldp q25, q14, [x13, #-1024]
  add x14, x12, #2048
  smlal v6.2d, v1.2s, v14.2s
  ldp q13, q28, [x7, #512]
  ldp q20, q8, [x8, #512]
  smull v21.2d, v26.2s, v0.2s
  smull2 v24.2d, v16.4s, v23.4s
  smlal2 v24.2d, v28.4s, v8.4s
  FASTP_ADR x16, Ldsa_neon_barrett
  smull2 v5.2d, v29.4s, v31.4s
  smlal2 v5.2d, v3.4s, v30.4s
  ldp q12, q18, [x13, #512]
  add x15, x13, #2048
  ldp q17, q11, [x12]
  smull2 v22.2d, v26.4s, v0.4s
  smlal2 v22.2d, v13.4s, v20.4s
  smull2 v7.2d, v4.4s, v9.4s
  smlal2 v7.2d, v10.4s, v2.4s
  smull v23.2d, v16.2s, v23.2s
  ldr q16, [x16]
  ldp q10, q9, [x12, #-512]
  smlal2 v7.2d, v1.4s, v14.4s
  ldp q14, q2, [x12, #512]
  smlal v23.2d, v28.2s, v8.2s
  smull v4.2d, v29.2s, v31.2s
  smlal2 v24.2d, v9.4s, v27.4s
  ldp q1, q26, [x13]
  smlal v4.2d, v3.2s, v30.2s
  ldp q8, q28, [x9, #512]
  smlal v4.2d, v19.2s, v25.2s
  smlal v21.2d, v13.2s, v20.2s
  ldp q20, q13, [x15, #-512]
  add x7, x7, #32
  ldp q0, q3, [x10, #512]
  smlal v21.2d, v10.2s, v15.2s
  smlal v21.2d, v14.2s, v12.2s
  movz x16, #15
  smlal2 v5.2d, v19.4s, v25.4s
  smlal2 v22.2d, v10.4s, v15.4s
  ldp q10, q30, [x14, #-512]
  smlal v6.2d, v11.2s, v26.2s
  smlal v23.2d, v9.2s, v27.2s
  smlal v23.2d, v2.2s, v18.2s
  add x12, x12, #32
  smlal v23.2d, v30.2s, v13.2s
  ldp q9, q25, [x15, #-1024]
  smlal v4.2d, v17.2s, v1.2s
  add x13, x13, #32
  smlal2 v22.2d, v14.4s, v12.4s
  ldp q12, q31, [x14, #-1024]
  smlal v6.2d, v31.2s, v25.2s
  smlal2 v22.2d, v10.4s, v20.4s
  smlal v21.2d, v10.2s, v20.2s
  smlal2 v22.2d, v8.4s, v0.4s
  smlal2 v5.2d, v17.4s, v1.4s
  smlal2 v5.2d, v12.4s, v9.4s
  add x8, x8, #32
  add x14, x14, #32
  ldp q1, q19, [x9]
  ldp q29, q15, [x10]
  smlal2 v5.2d, v1.4s, v29.4s
  smlal2 v24.2d, v2.4s, v18.4s
  smlal2 v24.2d, v30.4s, v13.4s
  smlal v4.2d, v12.2s, v9.2s
  smlal2 v7.2d, v11.4s, v26.4s
  smlal2 v7.2d, v31.4s, v25.4s
  add x9, x9, #32
  smlal v21.2d, v8.2s, v0.2s
  smlal2 v24.2d, v28.4s, v3.4s
  smlal v4.2d, v1.2s, v29.2s
  add x10, x10, #32
  add x15, x15, #32
  smlal2 v7.2d, v19.4s, v15.4s
  smlal v6.2d, v19.2s, v15.2s
  smlal v23.2d, v28.2s, v3.2s
  .p2align 4
Lfastpq_dsa_products6_neon_loop1:
  uzp1 v2.4s, v6.4s, v23.4s
  ldp q11, q12, [x13, #512]
  rshrn v8.2s, v5.2d, #22
  rshrn2 v8.4s, v22.2d, #22
  rshrn v13.2s, v4.2d, #22
  ldp q28, q27, [x8, #-1024]
  rshrn v31.2s, v7.2d, #22
  ldp q29, q25, [x7, #-512]
  rshrn v0.2s, v6.2d, #22
  ldp q9, q14, [x7, #-1024]
  rshrn2 v0.4s, v23.2d, #22
  smull v6.2d, v14.2s, v27.2s
  sqrdmulh v3.4s, v8.4s, v16.s[1]
  uzp1 v26.4s, v7.4s, v24.4s
  smull2 v7.2d, v14.4s, v27.4s
  uzp1 v15.4s, v5.4s, v22.4s
  smull2 v5.2d, v9.4s, v28.4s
  ldp q19, q18, [x8, #512]
  rshrn2 v31.4s, v24.2d, #22
  ldp q23, q10, [x7]
  ldp q20, q17, [x8, #-512]
  ldp q14, q1, [x7, #512]
  sqrdmulh v0.4s, v0.4s, v16.s[1]
  uzp1 v24.4s, v4.4s, v21.4s
  smull2 v22.2d, v29.4s, v20.4s
  sub v15.4s, v15.4s, v3.4s
  smlal2 v22.2d, v14.4s, v19.4s
  rshrn2 v13.4s, v21.2d, #22
  sqrdmulh v13.4s, v13.4s, v16.s[1]
  ldp q27, q30, [x8]
  smull v4.2d, v9.2s, v28.2s
  smull v21.2d, v29.2s, v20.2s
  smlal v21.2d, v14.2s, v19.2s
  smlal2 v7.2d, v10.4s, v30.4s
  shl v14.4s, v3.4s, #13
  sub v8.4s, v24.4s, v13.4s
  ldp q28, q19, [x13, #-1024]
  smlal v6.2d, v10.2s, v30.2s
  ldp q29, q30, [x12]
  smlal v4.2d, v23.2s, v27.2s
  sub v2.4s, v2.4s, v0.4s
  smlal2 v5.2d, v23.4s, v27.4s
  ldp q20, q10, [x12, #-1024]
  smlal2 v5.2d, v20.4s, v28.4s
  shl v24.4s, v14.4s, #10
  shl v3.4s, v13.4s, #13
  smlal v6.2d, v10.2s, v19.2s
  shl v9.4s, v3.4s, #10
  add v13.4s, v15.4s, v14.4s
  smull v23.2d, v25.2s, v17.2s
  ldp q15, q27, [x12, #-512]
  sub v14.4s, v13.4s, v24.4s
  add v13.4s, v8.4s, v3.4s
  smull2 v24.2d, v25.4s, v17.4s
  ldp q3, q25, [x13]
  smlal2 v24.2d, v1.4s, v18.4s
  smlal v23.2d, v1.2s, v18.2s
  ldp q18, q8, [x13, #-512]
  sub v13.4s, v13.4s, v9.4s
  smlal2 v7.2d, v10.4s, v19.4s
  smlal v23.2d, v27.2s, v8.2s
  stp q13, q14, [x6], #32
  sqrdmulh v31.4s, v31.4s, v16.s[1]
  smlal2 v24.2d, v27.4s, v8.4s
  ldp q14, q10, [x14, #-512]
  ldp q13, q19, [x10]
  smlal2 v7.2d, v30.4s, v25.4s
  ldp q1, q8, [x12, #512]
  smlal v21.2d, v15.2s, v18.2s
  sub v27.4s, v26.4s, v31.4s
  smlal v21.2d, v1.2s, v11.2s
  ldp q26, q17, [x9]
  smlal2 v5.2d, v29.4s, v3.4s
  smlal2 v22.2d, v15.4s, v18.4s
  smlal v6.2d, v30.2s, v25.2s
  smlal2 v22.2d, v1.4s, v11.4s
  add x12, x12, #32
  smlal v4.2d, v20.2s, v28.2s
  smlal2 v24.2d, v8.4s, v12.4s
  ldp q20, q18, [x15, #-1024]
  shl v9.4s, v0.4s, #13
  ldp q1, q30, [x10, #512]
  ldp q11, q0, [x15, #-512]
  ldp q15, q25, [x14, #-1024]
  smlal2 v22.2d, v14.4s, v11.4s
  smlal2 v7.2d, v25.4s, v18.4s
  smlal2 v5.2d, v15.4s, v20.4s
  shl v28.4s, v31.4s, #13
  smlal v6.2d, v25.2s, v18.2s
  smlal v4.2d, v29.2s, v3.2s
  add x15, x15, #32
  smlal2 v5.2d, v26.4s, v13.4s
  smlal v4.2d, v15.2s, v20.2s
  smlal2 v7.2d, v17.4s, v19.4s
  ldp q31, q25, [x9, #512]
  add x9, x9, #32
  shl v18.4s, v9.4s, #10
  smlal v6.2d, v17.2s, v19.2s
  shl v20.4s, v28.4s, #10
  smlal2 v22.2d, v31.4s, v1.4s
  smlal2 v24.2d, v10.4s, v0.4s
  add v15.4s, v2.4s, v9.4s
  smlal v23.2d, v8.2s, v12.2s
  smlal v4.2d, v26.2s, v13.2s
  sub v8.4s, v15.4s, v18.4s
  add x14, x14, #32
  add x8, x8, #32
  smlal v23.2d, v10.2s, v0.2s
  add x10, x10, #32
  add v3.4s, v27.4s, v28.4s
  smlal v21.2d, v14.2s, v11.2s
  smlal v21.2d, v31.2s, v1.2s
  sub v28.4s, v3.4s, v20.4s
  add x13, x13, #32
  smlal v23.2d, v25.2s, v30.2s
  add x7, x7, #32
  stp q8, q28, [x6], #32
  smlal2 v24.2d, v25.4s, v30.4s
  subs x16, x16, #1
  b.ne Lfastpq_dsa_products6_neon_loop1
  uzp1 v9.4s, v5.4s, v22.4s
  rshrn v11.2s, v6.2d, #22
  uzp1 v30.4s, v6.4s, v23.4s
  rshrn v29.2s, v7.2d, #22
  uzp1 v3.4s, v7.4s, v24.4s
  rshrn v2.2s, v5.2d, #22
  rshrn2 v2.4s, v22.2d, #22
  rshrn2 v11.4s, v23.2d, #22
  uzp1 v10.4s, v4.4s, v21.4s
  rshrn v14.2s, v4.2d, #22
  rshrn2 v14.4s, v21.2d, #22
  sqrdmulh v7.4s, v11.4s, v16.s[1]
  sqrdmulh v8.4s, v14.4s, v16.s[1]
  shl v17.4s, v8.4s, #13
  shl v28.4s, v17.4s, #10
  sub v26.4s, v10.4s, v8.4s
  shl v10.4s, v7.4s, #13
  rshrn2 v29.4s, v24.2d, #22
  sqrdmulh v29.4s, v29.4s, v16.s[1]
  shl v19.4s, v29.4s, #13
  sub v5.4s, v30.4s, v7.4s
  sqrdmulh v27.4s, v2.4s, v16.s[1]
  shl v22.4s, v27.4s, #13
  shl v8.4s, v22.4s, #10
  sub v13.4s, v3.4s, v29.4s
  add v26.4s, v26.4s, v17.4s
  shl v0.4s, v10.4s, #10
  sub v20.4s, v9.4s, v27.4s
  add v21.4s, v20.4s, v22.4s
  sub v11.4s, v21.4s, v8.4s
  sub v23.4s, v26.4s, v28.4s
  stp q23, q11, [x6], #32
  add v7.4s, v13.4s, v19.4s
  add v14.4s, v5.4s, v10.4s
  shl v17.4s, v19.4s, #10
  sub v29.4s, v14.4s, v0.4s
  sub v17.4s, v7.4s, v17.4s
  stp q29, q17, [x6], #32
  ret
FASTP_END fastpq_dsa_products6_neon

FASTP_TEXT fastpq_dsa_products7_neon
/* The sum of 7 products of the polynomials from x7 and x8 on, the last being at x9 and x10, to x6 + 64 (b3..b6) + 32 b2 +
 * 16 b1 with lanes (b0, b7). Sums are below 2^52 and their remainders below 0.95 q. */
  .p2align 6
FASTP_STATIC fastpq_dsa_products7_neon
  add x7, x7, #1024
  add x8, x8, #1024
  ldp q25, q31, [x7, #-1024]
  ldp q5, q7, [x8, #-1024]
  smull v4.2d, v25.2s, v5.2s
  smull2 v5.2d, v25.4s, v5.4s
  FASTP_ADR x11, Ldsa_neon_barrett
  add x12, x7, #2048
  add x13, x8, #2048
  smull v6.2d, v31.2s, v7.2s
  smull2 v7.2d, v31.4s, v7.4s
  ldr q16, [x11]
  ldp q25, q31, [x7, #-512]
  ldp q24, q3, [x8, #-512]
  smull v21.2d, v25.2s, v24.2s
  smull2 v22.2d, v25.4s, v24.4s
  add x14, x12, #2048
  add x15, x13, #2048
  smull v23.2d, v31.2s, v3.2s
  smull2 v24.2d, v31.4s, v3.4s
  ldp q25, q3, [x7]
  ldp q31, q1, [x8]
  smlal v4.2d, v25.2s, v31.2s
  smlal2 v5.2d, v25.4s, v31.4s
  smlal v6.2d, v3.2s, v1.2s
  smlal2 v7.2d, v3.4s, v1.4s
  ldp q25, q31, [x7, #512]
  ldp q1, q3, [x8, #512]
  smlal v21.2d, v25.2s, v1.2s
  smlal2 v22.2d, v25.4s, v1.4s
  smlal v23.2d, v31.2s, v3.2s
  smlal2 v24.2d, v31.4s, v3.4s
  ldp q1, q25, [x12, #-1024]
  ldp q3, q31, [x13, #-1024]
  smlal v4.2d, v1.2s, v3.2s
  smlal2 v5.2d, v1.4s, v3.4s
  smlal v6.2d, v25.2s, v31.2s
  smlal2 v7.2d, v25.4s, v31.4s
  ldp q1, q3, [x12, #-512]
  ldp q25, q31, [x13, #-512]
  smlal v21.2d, v1.2s, v25.2s
  smlal2 v22.2d, v1.4s, v25.4s
  smlal v23.2d, v3.2s, v31.2s
  smlal2 v24.2d, v3.4s, v31.4s
  ldp q1, q25, [x12]
  ldp q3, q31, [x13]
  smlal v4.2d, v1.2s, v3.2s
  smlal2 v5.2d, v1.4s, v3.4s
  smlal v6.2d, v25.2s, v31.2s
  smlal2 v7.2d, v25.4s, v31.4s
  ldp q1, q3, [x12, #512]
  ldp q25, q31, [x13, #512]
  smlal v21.2d, v1.2s, v25.2s
  smlal2 v22.2d, v1.4s, v25.4s
  smlal v23.2d, v3.2s, v31.2s
  smlal2 v24.2d, v3.4s, v31.4s
  ldp q1, q25, [x14, #-1024]
  ldp q3, q31, [x15, #-1024]
  smlal v4.2d, v1.2s, v3.2s
  smlal2 v5.2d, v1.4s, v3.4s
  smlal v6.2d, v25.2s, v31.2s
  smlal2 v7.2d, v25.4s, v31.4s
  ldp q1, q3, [x14, #-512]
  ldp q25, q31, [x15, #-512]
  add x7, x7, #32
  add x12, x12, #32
  ldp q27, q20, [x14]
  ldp q26, q30, [x14, #512]
  add x14, x14, #32
  add x8, x8, #32
  smlal v21.2d, v1.2s, v25.2s
  smlal2 v22.2d, v1.4s, v25.4s
  add x13, x13, #32
  ldp q1, q25, [x15]
  ldp q18, q2, [x15, #512]
  add x15, x15, #32
  ldp q28, q19, [x9]
  ldp q0, q17, [x9, #512]
  add x9, x9, #32
  ldp q29, q8, [x10]
  ldp q11, q12, [x10, #512]
  add x10, x10, #32
  movz x16, #15
  smlal v23.2d, v3.2s, v31.2s
  smlal2 v24.2d, v3.4s, v31.4s
  smlal v4.2d, v27.2s, v1.2s
  smlal2 v5.2d, v27.4s, v1.4s
  smlal v6.2d, v20.2s, v25.2s
  smlal2 v7.2d, v20.4s, v25.4s
  smlal v21.2d, v26.2s, v18.2s
  smlal2 v22.2d, v26.4s, v18.4s
  smlal v23.2d, v30.2s, v2.2s
  smlal2 v24.2d, v30.4s, v2.4s
  smlal v4.2d, v28.2s, v29.2s
  smlal2 v5.2d, v28.4s, v29.4s
  smlal v6.2d, v19.2s, v8.2s
  smlal2 v7.2d, v19.4s, v8.4s
  smlal v21.2d, v0.2s, v11.2s
  smlal2 v22.2d, v0.4s, v11.4s
  smlal v23.2d, v17.2s, v12.2s
  smlal2 v24.2d, v17.4s, v12.4s
  .p2align 4
Lfastpq_dsa_products7_neon_loop1:
  rshrn v3.2s, v4.2d, #22
  rshrn v31.2s, v5.2d, #22
  rshrn v1.2s, v6.2d, #22
  rshrn v27.2s, v7.2d, #22
  rshrn2 v3.4s, v21.2d, #22
  uzp1 v20.4s, v4.4s, v21.4s
  ldp q25, q18, [x7, #-1024]
  ldp q26, q2, [x8, #-1024]
  smull v4.2d, v25.2s, v26.2s
  ldp q30, q28, [x7, #-512]
  ldp q29, q19, [x8, #-512]
  smull v21.2d, v30.2s, v29.2s
  rshrn2 v31.4s, v22.2d, #22
  uzp1 v0.4s, v5.4s, v22.4s
  smull2 v5.2d, v25.4s, v26.4s
  smull2 v22.2d, v30.4s, v29.4s
  rshrn2 v1.4s, v23.2d, #22
  uzp1 v17.4s, v6.4s, v23.4s
  smull v6.2d, v18.2s, v2.2s
  smull v23.2d, v28.2s, v19.2s
  rshrn2 v27.4s, v24.2d, #22
  uzp1 v25.4s, v7.4s, v24.4s
  smull2 v7.2d, v18.4s, v2.4s
  smull2 v24.2d, v28.4s, v19.4s
  ldp q26, q29, [x7]
  ldp q30, q2, [x8]
  smlal v4.2d, v26.2s, v30.2s
  smlal2 v5.2d, v26.4s, v30.4s
  smlal v6.2d, v29.2s, v2.2s
  ldp q18, q19, [x7, #512]
  ldp q28, q26, [x8, #512]
  smlal v21.2d, v18.2s, v28.2s
  smlal2 v7.2d, v29.4s, v2.4s
  smlal2 v22.2d, v18.4s, v28.4s
  sqrdmulh v30.4s, v3.4s, v16.s[1]
  smlal v23.2d, v19.2s, v26.2s
  smlal2 v24.2d, v19.4s, v26.4s
  ldp q2, q29, [x12, #-1024]
  ldp q18, q28, [x13, #-1024]
  smlal v4.2d, v2.2s, v18.2s
  sqrdmulh v3.4s, v31.4s, v16.s[1]
  smlal2 v5.2d, v2.4s, v18.4s
  shl v19.4s, v30.4s, #13
  sub v20.4s, v20.4s, v30.4s
  smlal v6.2d, v29.2s, v28.2s
  smlal2 v7.2d, v29.4s, v28.4s
  add v20.4s, v20.4s, v19.4s
  shl v19.4s, v19.4s, #10
  ldp q26, q31, [x12, #-512]
  ldp q2, q18, [x13, #-512]
  smlal v21.2d, v26.2s, v2.2s
  smlal2 v22.2d, v26.4s, v2.4s
  sub v20.4s, v20.4s, v19.4s
  shl v30.4s, v3.4s, #13
  smlal v23.2d, v31.2s, v18.2s
  smlal2 v24.2d, v31.4s, v18.4s
  sub v0.4s, v0.4s, v3.4s
  sqrdmulh v28.4s, v1.4s, v16.s[1]
  ldp q29, q2, [x12]
  ldp q26, q19, [x13]
  smlal v4.2d, v29.2s, v26.2s
  add v0.4s, v0.4s, v30.4s
  shl v30.4s, v30.4s, #10
  smlal2 v5.2d, v29.4s, v26.4s
  smlal v6.2d, v2.2s, v19.2s
  sub v0.4s, v0.4s, v30.4s
  smlal2 v7.2d, v2.4s, v19.4s
  ldp q18, q31, [x12, #512]
  ldp q3, q1, [x13, #512]
  smlal v21.2d, v18.2s, v3.2s
  stp q20, q0, [x6], #32
  shl v26.4s, v28.4s, #13
  sub v17.4s, v17.4s, v28.4s
  sqrdmulh v29.4s, v27.4s, v16.s[1]
  smlal2 v22.2d, v18.4s, v3.4s
  add v17.4s, v17.4s, v26.4s
  shl v26.4s, v26.4s, #10
  smlal v23.2d, v31.2s, v1.2s
  smlal2 v24.2d, v31.4s, v1.4s
  sub v17.4s, v17.4s, v26.4s
  ldp q30, q2, [x14, #-1024]
  ldp q19, q0, [x15, #-1024]
  smlal v4.2d, v30.2s, v19.2s
  smlal2 v5.2d, v30.4s, v19.4s
  shl v20.4s, v29.4s, #13
  sub v25.4s, v25.4s, v29.4s
  smlal v6.2d, v2.2s, v0.2s
  smlal2 v7.2d, v2.4s, v0.4s
  add v25.4s, v25.4s, v20.4s
  shl v20.4s, v20.4s, #10
  ldp q28, q27, [x14, #-512]
  ldp q3, q18, [x15, #-512]
  smlal v21.2d, v28.2s, v3.2s
  smlal2 v22.2d, v28.4s, v3.4s
  add x7, x7, #32
  add x12, x12, #32
  ldp q1, q31, [x14]
  ldp q26, q19, [x14, #512]
  add x14, x14, #32
  add x8, x8, #32
  sub v25.4s, v25.4s, v20.4s
  smlal v23.2d, v27.2s, v18.2s
  smlal2 v24.2d, v27.4s, v18.4s
  add x13, x13, #32
  ldp q30, q29, [x15]
  ldp q0, q2, [x15, #512]
  add x15, x15, #32
  ldp q3, q28, [x9]
  ldp q20, q18, [x9, #512]
  add x9, x9, #32
  ldp q27, q13, [x10]
  ldp q14, q15, [x10, #512]
  add x10, x10, #32
  stp q17, q25, [x6], #32
  smlal v4.2d, v1.2s, v30.2s
  smlal2 v5.2d, v1.4s, v30.4s
  smlal v6.2d, v31.2s, v29.2s
  smlal2 v7.2d, v31.4s, v29.4s
  smlal v21.2d, v26.2s, v0.2s
  smlal2 v22.2d, v26.4s, v0.4s
  smlal v23.2d, v19.2s, v2.2s
  smlal2 v24.2d, v19.4s, v2.4s
  smlal v4.2d, v3.2s, v27.2s
  smlal2 v5.2d, v3.4s, v27.4s
  smlal v6.2d, v28.2s, v13.2s
  smlal2 v7.2d, v28.4s, v13.4s
  smlal v21.2d, v20.2s, v14.2s
  smlal2 v22.2d, v20.4s, v14.4s
  smlal v23.2d, v18.2s, v15.2s
  smlal2 v24.2d, v18.4s, v15.4s
  subs x16, x16, #1
  b.ne Lfastpq_dsa_products7_neon_loop1
  rshrn v20.2s, v7.2d, #22
  uzp1 v0.4s, v4.4s, v21.4s
  rshrn v19.2s, v5.2d, #22
  rshrn v10.2s, v6.2d, #22
  rshrn2 v19.4s, v22.2d, #22
  sqrdmulh v30.4s, v19.4s, v16.s[1]
  rshrn2 v20.4s, v24.2d, #22
  rshrn2 v10.4s, v23.2d, #22
  sqrdmulh v28.4s, v10.4s, v16.s[1]
  rshrn v1.2s, v4.2d, #22
  rshrn2 v1.4s, v21.2d, #22
  uzp1 v3.4s, v5.4s, v22.4s
  sub v21.4s, v3.4s, v30.4s
  sqrdmulh v20.4s, v20.4s, v16.s[1]
  uzp1 v3.4s, v7.4s, v24.4s
  sub v22.4s, v3.4s, v20.4s
  sqrdmulh v17.4s, v1.4s, v16.s[1]
  shl v27.4s, v17.4s, #13
  sub v26.4s, v0.4s, v17.4s
  add v9.4s, v26.4s, v27.4s
  uzp1 v23.4s, v6.4s, v23.4s
  shl v4.4s, v27.4s, #10
  sub v26.4s, v23.4s, v28.4s
  sub v4.4s, v9.4s, v4.4s
  shl v18.4s, v20.4s, #13
  shl v10.4s, v28.4s, #13
  add v2.4s, v26.4s, v10.4s
  shl v19.4s, v30.4s, #13
  add v17.4s, v22.4s, v18.4s
  shl v28.4s, v10.4s, #10
  add v6.4s, v21.4s, v19.4s
  shl v16.4s, v18.4s, #10
  sub v29.4s, v2.4s, v28.4s
  shl v0.4s, v19.4s, #10
  sub v22.4s, v6.4s, v0.4s
  stp q4, q22, [x6], #32
  sub v17.4s, v17.4s, v16.4s
  stp q29, q17, [x6], #32
  ret
FASTP_END fastpq_dsa_products7_neon

FASTP_TEXT fastpq_dsa_products8_neon
/* The sum of 8 products of the polynomials from x7 and x8 on, the last being at x9 and x10, to x6 + 64 (b3..b6) + 32 b2 +
 * 16 b1 with lanes (b0, b7). Sums are below 2^52 and their remainders below 0.95 q. */
  .p2align 6
FASTP_STATIC fastpq_dsa_products8_neon
  add x7, x7, #1024
  FASTP_ADR x11, Ldsa_neon_barrett
  ldp q25, q12, [x7, #-512]
  add x8, x8, #1024
  ldp q18, q2, [x8, #-512]
  smull v21.2d, v25.2s, v18.2s
  ldp q27, q11, [x7, #-1024]
  add x13, x8, #2048
  ldr q16, [x11]
  ldp q13, q0, [x8, #-1024]
  smull v4.2d, v27.2s, v13.2s
  smull2 v5.2d, v27.4s, v13.4s
  ldp q19, q13, [x7]
  smull v23.2d, v12.2s, v2.2s
  add x12, x7, #2048
  smull v6.2d, v11.2s, v0.2s
  ldp q3, q28, [x8]
  smlal v6.2d, v13.2s, v28.2s
  ldp q9, q14, [x7, #512]
  add x15, x13, #2048
  add x17, x15, #2048
  smull2 v22.2d, v25.4s, v18.4s
  ldp q17, q27, [x13, #-512]
  ldp q31, q30, [x8, #512]
  smlal v21.2d, v9.2s, v31.2s
  smlal2 v5.2d, v19.4s, v3.4s
  ldp q26, q1, [x13, #-1024]
  smull2 v7.2d, v11.4s, v0.4s
  smlal2 v22.2d, v9.4s, v31.4s
  ldp q18, q29, [x12, #-512]
  ldp q25, q20, [x12]
  ldp q9, q31, [x12, #-1024]
  smlal2 v5.2d, v9.4s, v26.4s
  add x14, x12, #2048
  add x16, x14, #2048
  smull2 v24.2d, v12.4s, v2.4s
  ldp q12, q10, [x13]
  smlal v4.2d, v19.2s, v3.2s
  smlal2 v24.2d, v14.4s, v30.4s
  smlal v23.2d, v14.2s, v30.2s
  smlal v4.2d, v9.2s, v26.2s
  smlal2 v7.2d, v13.4s, v28.4s
  ldp q26, q8, [x13, #512]
  ldp q19, q14, [x10, #512]
  smlal2 v22.2d, v18.4s, v17.4s
  ldp q9, q30, [x14, #-1024]
  smlal2 v7.2d, v31.4s, v1.4s
  smlal2 v7.2d, v20.4s, v10.4s
  smlal2 v24.2d, v29.4s, v27.4s
  ldp q11, q3, [x12, #512]
  smlal v21.2d, v18.2s, v17.2s
  add x13, x13, #32
  smlal v6.2d, v31.2s, v1.2s
  smlal v6.2d, v20.2s, v10.2s
  smlal v4.2d, v25.2s, v12.2s
  smlal2 v24.2d, v3.4s, v8.4s
  smlal v23.2d, v29.2s, v27.2s
  ldp q17, q13, [x15, #-1024]
  ldp q28, q29, [x15]
  smlal v21.2d, v11.2s, v26.2s
  ldp q0, q1, [x9, #512]
  smlal v6.2d, v30.2s, v13.2s
  ldp q27, q2, [x14]
  smlal2 v7.2d, v30.4s, v13.4s
  smlal2 v22.2d, v11.4s, v26.4s
  smlal2 v7.2d, v2.4s, v29.4s
  smlal v6.2d, v2.2s, v29.2s
  smlal v4.2d, v9.2s, v17.2s
  ldp q10, q13, [x14, #-512]
  ldp q18, q20, [x15, #-512]
  smlal2 v24.2d, v13.4s, v20.4s
  smlal2 v5.2d, v25.4s, v12.4s
  smlal2 v5.2d, v9.4s, v17.4s
  add x8, x8, #32
  ldp q12, q9, [x15, #512]
  smlal v23.2d, v3.2s, v8.2s
  ldp q11, q3, [x14, #512]
  add x15, x15, #32
  smlal v4.2d, v27.2s, v28.2s
  add x14, x14, #32
  ldp q30, q29, [x9]
  smlal2 v22.2d, v10.4s, v18.4s
  add x12, x12, #32
  smlal2 v5.2d, v27.4s, v28.4s
  ldp q28, q2, [x17, #-512]
  add x9, x9, #32
  smlal v21.2d, v10.2s, v18.2s
  ldp q17, q8, [x17, #-1024]
  smlal v21.2d, v11.2s, v12.2s
  ldp q25, q31, [x16, #-1024]
  smlal v6.2d, v31.2s, v8.2s
  ldp q26, q10, [x16, #-512]
  smlal2 v22.2d, v11.4s, v12.4s
  smlal v21.2d, v26.2s, v28.2s
  smlal2 v24.2d, v3.4s, v9.4s
  smlal v23.2d, v13.2s, v20.2s
  add x16, x16, #32
  smlal v23.2d, v3.2s, v9.2s
  smlal2 v7.2d, v31.4s, v8.4s
  smlal2 v22.2d, v26.4s, v28.4s
  smlal2 v24.2d, v10.4s, v2.4s
  smlal v4.2d, v25.2s, v17.2s
  smlal2 v5.2d, v25.4s, v17.4s
  ldp q3, q8, [x10]
  smlal v6.2d, v29.2s, v8.2s
  smlal2 v7.2d, v29.4s, v8.4s
  smlal2 v22.2d, v0.4s, v19.4s
  smlal2 v5.2d, v30.4s, v3.4s
  add x7, x7, #32
  smlal v21.2d, v0.2s, v19.2s
  smlal v4.2d, v30.2s, v3.2s
  movz x11, #15
  add x10, x10, #32
  add x17, x17, #32
  smlal v23.2d, v10.2s, v2.2s
  smlal v23.2d, v1.2s, v14.2s
  smlal2 v24.2d, v1.4s, v14.4s
  .p2align 4
Lfastpq_dsa_products8_neon_loop1:
  ldp q20, q9, [x7, #512]
  rshrn v30.2s, v7.2d, #22
  ldp q25, q19, [x7, #-512]
  ldp q27, q8, [x7, #-1024]
  rshrn2 v30.4s, v24.2d, #22
  uzp1 v11.4s, v5.4s, v22.4s
  rshrn v10.2s, v6.2d, #22
  uzp1 v26.4s, v7.4s, v24.4s
  ldp q18, q28, [x8, #-512]
  smull2 v24.2d, v19.4s, v28.4s
  uzp1 v2.4s, v6.4s, v23.4s
  ldp q17, q14, [x13, #-1024]
  rshrn2 v10.4s, v23.2d, #22
  smull v23.2d, v19.2s, v28.2s
  ldp q28, q1, [x8, #-1024]
  smull v6.2d, v8.2s, v1.2s
  rshrn v12.2s, v5.2d, #22
  rshrn2 v12.4s, v22.2d, #22
  rshrn v29.2s, v4.2d, #22
  smull2 v5.2d, v27.4s, v28.4s
  sqrdmulh v0.4s, v10.4s, v16.s[1]
  uzp1 v19.4s, v4.4s, v21.4s
  sqrdmulh v12.4s, v12.4s, v16.s[1]
  smull v4.2d, v27.2s, v28.2s
  rshrn2 v29.4s, v21.2d, #22
  smull v21.2d, v25.2s, v18.2s
  shl v31.4s, v0.4s, #13
  smull2 v7.2d, v8.4s, v1.4s
  sub v1.4s, v11.4s, v12.4s
  smull2 v22.2d, v25.4s, v18.4s
  ldp q28, q18, [x8]
  sqrdmulh v3.4s, v29.4s, v16.s[1]
  ldp q13, q25, [x7]
  smlal2 v5.2d, v13.4s, v28.4s
  shl v8.4s, v3.4s, #13
  smlal v6.2d, v25.2s, v18.2s
  sub v19.4s, v19.4s, v3.4s
  ldp q29, q10, [x8, #512]
  smlal2 v24.2d, v9.4s, v10.4s
  shl v27.4s, v12.4s, #13
  smlal v4.2d, v13.2s, v28.2s
  add v19.4s, v19.4s, v8.4s
  ldp q11, q12, [x13, #512]
  smlal2 v7.2d, v25.4s, v18.4s
  ldp q18, q25, [x13, #-512]
  smlal v21.2d, v20.2s, v29.2s
  add v1.4s, v1.4s, v27.4s
  ldp q13, q3, [x12, #-1024]
  smlal2 v7.2d, v3.4s, v14.4s
  smlal v6.2d, v3.2s, v14.2s
  ldp q14, q28, [x12]
  smlal v23.2d, v9.2s, v10.2s
  ldp q3, q10, [x13]
  sqrdmulh v30.4s, v30.4s, v16.s[1]
  smlal v6.2d, v28.2s, v10.2s
  shl v9.4s, v27.4s, #10
  smlal2 v5.2d, v13.4s, v17.4s
  smlal2 v22.2d, v20.4s, v29.4s
  ldp q20, q27, [x12, #-512]
  smlal v4.2d, v13.2s, v17.2s
  smlal v4.2d, v14.2s, v3.2s
  shl v17.4s, v30.4s, #13
  smlal2 v5.2d, v14.4s, v3.4s
  sub v3.4s, v1.4s, v9.4s
  ldp q29, q14, [x12, #512]
  smlal2 v24.2d, v27.4s, v25.4s
  sub v0.4s, v2.4s, v0.4s
  smlal2 v22.2d, v20.4s, v18.4s
  shl v8.4s, v8.4s, #10
  smlal v21.2d, v20.2s, v18.2s
  smlal v21.2d, v29.2s, v11.2s
  sub v30.4s, v26.4s, v30.4s
  smlal2 v22.2d, v29.4s, v11.4s
  add v13.4s, v0.4s, v31.4s
  ldp q1, q11, [x14, #-1024]
  smlal v23.2d, v27.2s, v25.2s
  sub v27.4s, v19.4s, v8.4s
  shl v31.4s, v31.4s, #10
  ldp q9, q2, [x15, #-1024]
  smlal v6.2d, v11.2s, v2.2s
  add v25.4s, v30.4s, v17.4s
  add x7, x7, #32
  ldp q26, q20, [x14]
  add x8, x8, #32
  stp q27, q3, [x6], #32
  smlal2 v24.2d, v14.4s, v12.4s
  ldp q18, q8, [x14, #-512]
  smlal2 v7.2d, v28.4s, v10.4s
  ldp q0, q29, [x15, #-512]
  ldp q10, q3, [x15]
  smlal v23.2d, v14.2s, v12.2s
  smlal v23.2d, v8.2s, v29.2s
  smlal v6.2d, v20.2s, v3.2s
  ldp q19, q30, [x10, #512]
  smlal2 v7.2d, v11.4s, v2.4s
  smlal2 v22.2d, v18.4s, v0.4s
  ldp q27, q2, [x10]
  smlal2 v24.2d, v8.4s, v29.4s
  smlal2 v7.2d, v20.4s, v3.4s
  ldp q3, q29, [x16, #-512]
  ldp q28, q12, [x17, #-1024]
  smlal v21.2d, v18.2s, v0.2s
  shl v14.4s, v17.4s, #10
  ldp q18, q8, [x16, #-1024]
  smlal v6.2d, v8.2s, v12.2s
  sub v11.4s, v25.4s, v14.4s
  sub v13.4s, v13.4s, v31.4s
  smlal2 v5.2d, v1.4s, v9.4s
  smlal v4.2d, v1.2s, v9.2s
  ldp q25, q1, [x14, #512]
  smlal2 v5.2d, v26.4s, v10.4s
  ldp q17, q0, [x15, #512]
  add x14, x14, #32
  smlal v4.2d, v26.2s, v10.2s
  smlal v4.2d, v18.2s, v28.2s
  ldp q10, q9, [x17, #-512]
  add x10, x10, #32
  add x12, x12, #32
  smlal2 v24.2d, v1.4s, v0.4s
  ldp q26, q31, [x9]
  ldp q20, q14, [x9, #512]
  add x9, x9, #32
  smlal v4.2d, v26.2s, v27.2s
  smlal v21.2d, v25.2s, v17.2s
  smlal2 v5.2d, v18.4s, v28.4s
  add x13, x13, #32
  smlal v21.2d, v3.2s, v10.2s
  smlal v21.2d, v20.2s, v19.2s
  smlal v6.2d, v31.2s, v2.2s
  smlal2 v24.2d, v29.4s, v9.4s
  smlal v23.2d, v1.2s, v0.2s
  smlal v23.2d, v29.2s, v9.2s
  add x15, x15, #32
  add x16, x16, #32
  smlal2 v7.2d, v8.4s, v12.4s
  smlal2 v22.2d, v25.4s, v17.4s
  smlal2 v22.2d, v3.4s, v10.4s
  smlal2 v7.2d, v31.4s, v2.4s
  smlal v23.2d, v14.2s, v30.2s
  add x17, x17, #32
  smlal2 v22.2d, v20.4s, v19.4s
  stp q13, q11, [x6], #32
  smlal2 v5.2d, v26.4s, v27.4s
  smlal2 v24.2d, v14.4s, v30.4s
  subs x11, x11, #1
  b.ne Lfastpq_dsa_products8_neon_loop1
  rshrn v20.2s, v7.2d, #22
  uzp1 v0.4s, v4.4s, v21.4s
  rshrn v19.2s, v5.2d, #22
  rshrn v10.2s, v6.2d, #22
  rshrn2 v19.4s, v22.2d, #22
  sqrdmulh v30.4s, v19.4s, v16.s[1]
  rshrn2 v20.4s, v24.2d, #22
  rshrn2 v10.4s, v23.2d, #22
  sqrdmulh v28.4s, v10.4s, v16.s[1]
  rshrn v1.2s, v4.2d, #22
  rshrn2 v1.4s, v21.2d, #22
  uzp1 v3.4s, v5.4s, v22.4s
  sub v21.4s, v3.4s, v30.4s
  sqrdmulh v20.4s, v20.4s, v16.s[1]
  uzp1 v3.4s, v7.4s, v24.4s
  sub v22.4s, v3.4s, v20.4s
  sqrdmulh v17.4s, v1.4s, v16.s[1]
  shl v27.4s, v17.4s, #13
  sub v26.4s, v0.4s, v17.4s
  add v9.4s, v26.4s, v27.4s
  uzp1 v23.4s, v6.4s, v23.4s
  shl v4.4s, v27.4s, #10
  sub v26.4s, v23.4s, v28.4s
  sub v4.4s, v9.4s, v4.4s
  shl v18.4s, v20.4s, #13
  shl v10.4s, v28.4s, #13
  add v2.4s, v26.4s, v10.4s
  shl v19.4s, v30.4s, #13
  add v17.4s, v22.4s, v18.4s
  shl v28.4s, v10.4s, #10
  add v6.4s, v21.4s, v19.4s
  shl v16.4s, v18.4s, #10
  sub v29.4s, v2.4s, v28.4s
  shl v0.4s, v19.4s, #10
  sub v22.4s, v6.4s, v0.4s
  stp q4, q22, [x6], #32
  sub v17.4s, v17.4s, v16.4s
  stp q29, q17, [x6], #32
  ret
FASTP_END fastpq_dsa_products8_neon

FASTP_TEXT fastpq_dsa_commit_end44_neon
/* With b = w + gamma2 modulo q in [0, q), r1 = floor((b - 1) / 2 gamma2), or 0 for b = 0, and r0 + gamma2 = b - r1 2 gamma2:
 * the last interval needs no case of its own. From -w at x8 to w1 at x6 and low at x7. */
  .p2align 6
FASTP_STATIC fastpq_dsa_commit_end44_neon
  movz w13, #704
  FASTP_ADR x12, Ldsa_neon_threes
  movz w11, #47616
  dup v0.8h, w11
  movk w13, #11275, lsl #16
  movz w11, #21505
  movk w11, #129, lsl #16
  movz x14, #8
  ldr q4, [x12]
  dup v3.4s, w13
  movz w9, #29696
  movk w9, #1, lsl #16
  dup v2.4s, w11
  dup v1.4s, w9
  .p2align 4
Lfastpq_dsa_commit_end44_neon_loop1:
  ldp q17, q29, [x8, #512]
  sub v21.4s, v2.4s, v29.4s
  ldp q27, q19, [x8, #256]
  sub v23.4s, v2.4s, v27.4s
  sub v7.4s, v1.4s, v17.4s
  sub v28.4s, v1.4s, v27.4s
  umin v26.4s, v28.4s, v23.4s
  sub v5.4s, v2.4s, v17.4s
  umin v7.4s, v7.4s, v5.4s
  ldp q20, q27, [x8]
  sqdmulh v5.4s, v7.4s, v3.4s
  sub v18.4s, v2.4s, v27.4s
  ldp q24, q16, [x8, #768]
  sub v17.4s, v2.4s, v24.4s
  sqdmulh v6.4s, v26.4s, v3.4s
  sub v28.4s, v2.4s, v20.4s
  sub v24.4s, v1.4s, v24.4s
  umin v24.4s, v24.4s, v17.4s
  sqdmulh v31.4s, v24.4s, v3.4s
  uzp2 v30.8h, v5.8h, v31.8h
  sub v23.4s, v1.4s, v20.4s
  umin v25.4s, v23.4s, v28.4s
  sub v22.4s, v1.4s, v27.4s
  umin v17.4s, v22.4s, v18.4s
  sqdmulh v20.4s, v25.4s, v3.4s
  uzp2 v31.8h, v20.8h, v6.8h
  shl v23.8h, v30.8h, #2
  umlsl2 v24.4s, v23.8h, v0.8h
  sub v20.4s, v1.4s, v19.4s
  sqdmulh v5.4s, v17.4s, v3.4s
  uzp1 v22.16b, v31.16b, v30.16b
  sub v18.4s, v2.4s, v19.4s
  umin v19.4s, v20.4s, v18.4s
  sqdmulh v30.4s, v19.4s, v3.4s
  ushr v28.8h, v22.8h, #8
  sub v20.4s, v2.4s, v16.4s
  sub v6.4s, v1.4s, v29.4s
  shl v18.8h, v31.8h, #2
  umlsl v25.4s, v18.4h, v0.4h
  umlsl v7.4s, v23.4h, v0.4h
  sub v23.4s, v1.4s, v16.4s
  umin v27.4s, v6.4s, v21.4s
  uzp2 v21.8h, v5.8h, v30.8h
  umin v29.4s, v23.4s, v20.4s
  sqdmulh v20.4s, v27.4s, v3.4s
  sqdmulh v23.4s, v29.4s, v3.4s
  umlsl2 v26.4s, v18.8h, v0.8h
  shl v6.8h, v21.8h, #2
  uzp2 v20.8h, v20.8h, v23.8h
  uzp1 v16.16b, v21.16b, v20.16b
  umlsl v17.4s, v6.4h, v0.4h
  stp q25, q26, [x7], #32
  ushr v26.8h, v16.8h, #8
  sli v16.8h, v26.8h, #6
  shl v25.8h, v20.8h, #2
  ushr v30.4s, v16.4s, #16
  sli v16.4s, v30.4s, #12
  umlsl v27.4s, v25.4h, v0.4h
  umlsl2 v19.4s, v6.8h, v0.8h
  sli v22.8h, v28.8h, #6
  add x8, x8, #32
  stp q7, q24, [x7], #32
  umlsl2 v29.4s, v25.8h, v0.8h
  ushr v7.4s, v22.4s, #16
  tbl v26.16b, {v16.16b}, v4.16b
  sli v22.4s, v7.4s, #12
  tbl v21.16b, {v22.16b}, v4.16b
  str q21, [x6], #12
  str q26, [x6], #12
  stp q17, q19, [x7], #32
  stp q27, q29, [x7], #32
  subs x14, x14, #1
  b.ne Lfastpq_dsa_commit_end44_neon_loop1
  ret
FASTP_END fastpq_dsa_commit_end44_neon

FASTP_TEXT fastpq_dsa_verify_end44_neon
/* With a = w modulo q, u = floor((a - 1) / gamma2) modulo 2m indexes the half interval, and UseHint returns
 * ((u xor h) + 1) >> 1 modulo m. With b = -w modulo q, u = 2m - 1 - floor((max(b, 1) - 1) / gamma2).
 * From -w at x7 to w1 at x6, which holds the hints on entry. For public data. */
  .p2align 6
FASTP_STATIC fastpq_dsa_verify_end44_neon
  movz w8, #57345
  movz w9, #1409
  ldp q0, q1, [x6]
  movi v2.16b, #1
  FASTP_ADR x10, Ldsa_neon_bits
  movi v3.16b, #2
  FASTP_ADR x11, Ldsa_neon_threes
  movz x12, #8
  movk w8, #127, lsl #16
  movk w9, #22550, lsl #16
  movi v4.16b, #87
  movi v5.16b, #44
  dup v6.4s, w8
  dup v7.4s, w9
  ldp q17, q16, [x10]
  ldr q18, [x11]
  .p2align 4
Lfastpq_dsa_verify_end44_neon_loop1:
  ldp q19, q20, [x7]
  ldp q21, q22, [x7, #256]
  ldp q23, q24, [x7, #512]
  ldp q25, q26, [x7, #768]
  add v27.4s, v19.4s, v6.4s
  add v28.4s, v21.4s, v6.4s
  add x7, x7, #32
  umin v19.4s, v19.4s, v27.4s
  add v29.4s, v23.4s, v6.4s
  umin v21.4s, v21.4s, v28.4s
  sqdmulh v19.4s, v19.4s, v7.4s
  add v30.4s, v25.4s, v6.4s
  umin v23.4s, v23.4s, v29.4s
  sqdmulh v21.4s, v21.4s, v7.4s
  umin v25.4s, v25.4s, v30.4s
  sqdmulh v23.4s, v23.4s, v7.4s
  add v31.4s, v20.4s, v6.4s
  add v27.4s, v22.4s, v6.4s
  sqdmulh v25.4s, v25.4s, v7.4s
  umin v20.4s, v20.4s, v31.4s
  add v28.4s, v24.4s, v6.4s
  umin v22.4s, v22.4s, v27.4s
  sqdmulh v20.4s, v20.4s, v7.4s
  add v29.4s, v26.4s, v6.4s
  umin v24.4s, v24.4s, v28.4s
  sqdmulh v22.4s, v22.4s, v7.4s
  umin v26.4s, v26.4s, v29.4s
  sqdmulh v24.4s, v24.4s, v7.4s
  uzp2 v30.8h, v19.8h, v21.8h
  uzp2 v31.8h, v23.8h, v25.8h
  sqdmulh v26.4s, v26.4s, v7.4s
  tbl v27.16b, {v0.16b, v1.16b}, v17.16b
  uzp1 v28.16b, v30.16b, v31.16b
  cmtst v29.16b, v27.16b, v16.16b
  sub v19.16b, v4.16b, v28.16b
  add v17.16b, v17.16b, v3.16b
  ushr v21.16b, v29.16b, #7
  eor v23.16b, v19.16b, v21.16b
  uzp2 v25.8h, v20.8h, v22.8h
  uzp2 v30.8h, v24.8h, v26.8h
  uhadd v19.16b, v23.16b, v2.16b
  tbl v31.16b, {v0.16b, v1.16b}, v17.16b
  uzp1 v27.16b, v25.16b, v30.16b
  cmeq v28.16b, v19.16b, v5.16b
  cmtst v29.16b, v31.16b, v16.16b
  sub v21.16b, v4.16b, v27.16b
  bic v19.16b, v19.16b, v28.16b
  ushr v20.16b, v29.16b, #7
  ushr v22.8h, v19.8h, #8
  eor v24.16b, v21.16b, v20.16b
  sli v19.8h, v22.8h, #6
  uhadd v21.16b, v24.16b, v2.16b
  ushr v26.4s, v19.4s, #16
  cmeq v23.16b, v21.16b, v5.16b
  sli v19.4s, v26.4s, #12
  bic v21.16b, v21.16b, v23.16b
  add v17.16b, v17.16b, v3.16b
  ushr v25.8h, v21.8h, #8
  tbl v30.16b, {v19.16b}, v18.16b
  sli v21.8h, v25.8h, #6
  str q30, [x6], #12
  ushr v31.4s, v21.4s, #16
  sli v21.4s, v31.4s, #12
  tbl v27.16b, {v21.16b}, v18.16b
  str q27, [x6], #12
  subs x12, x12, #1
  b.ne Lfastpq_dsa_verify_end44_neon_loop1
  ret
FASTP_END fastpq_dsa_verify_end44_neon

FASTP_TEXT fastpq_dsa_mask_ntt17_neon
/* The negated NTT of a mask, bounded by 4.2 q in absolute value. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_mask_ntt17_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  FASTP_ADR x17, Ldsa_neon_fields18
  ldp q0, q1, [x17]
  ldr q2, [x17, #32]
  add x5, x2, #1024
  movz x6, #16
  FASTP_ADR x4, Ldsa_neon_head
  .p2align 4
Lfastpq_dsa_mask_ntt17_neon_loop1:
  ldur q17, [x1, #20]
  ldr q14, [x1]
  tbl v29.16b, {v14.16b}, v0.16b
  ldr q15, [x4, #128]
  ushl v20.4s, v29.4s, v2.4s
  ldur q16, [x1, #18]
  ldur q7, [x1, #9]
  tbl v27.16b, {v17.16b}, v1.16b
  ushl v18.4s, v27.4s, v2.4s
  usra v15.4s, v20.4s, #14
  tbl v27.16b, {v7.16b}, v0.16b
  ldr q19, [x4, #128]
  tbl v25.16b, {v16.16b}, v0.16b
  ushl v8.4s, v27.4s, v2.4s
  usra v19.4s, v8.4s, #14
  stp q15, q19, [x5], #32
  ldr q14, [x4, #128]
  ldr q19, [x4, #128]
  usra v14.4s, v18.4s, #14
  ushl v10.4s, v25.4s, v2.4s
  usra v19.4s, v10.4s, #14
  stp q19, q14, [x5], #32
  add x1, x1, #36
  subs x6, x6, #1
  b.ne Lfastpq_dsa_mask_ntt17_neon_loop1
  mov x6, x2
  add x7, x2, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x2
  bl fastpq_dsa_forward_tail_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_mask_ntt17_neon

FASTP_TEXT fastpq_dsa_mask_ntt17_with_neon
/* The negated NTT of a mask, bounded by 4.2 q in absolute value. With a job. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_mask_ntt17_with_neon
  sub sp, sp, #160
  .cfi_def_cfa 31, 160
  stp x19, x20, [sp, #0]
  stp x21, x22, [sp, #16]
  stp x23, x24, [sp, #32]
  stp x25, x26, [sp, #48]
  stp x27, x28, [sp, #64]
  stp x29, x30, [sp, #80]
  stp d8, d9, [sp, #96]
  stp d10, d11, [sp, #112]
  stp d12, d13, [sp, #128]
  stp d14, d15, [sp, #144]
  .cfi_offset 19, -160
  .cfi_offset 20, -152
  .cfi_offset 21, -144
  .cfi_offset 22, -136
  .cfi_offset 23, -128
  .cfi_offset 24, -120
  .cfi_offset 25, -112
  .cfi_offset 26, -104
  .cfi_offset 27, -96
  .cfi_offset 28, -88
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x6, x4
  mov x7, x3
  mov x8, x2
  bl fastpq_dsa_job_begin_neon
  mov x2, x5
  sub x6, x19, #3680
  mov x7, x1
  bl fastpq_dsa_mask_head17_with_neon
  mov x6, x0
  sub x7, x19, #3680
  bl fastpq_dsa_forward_tail_with_neon
  mov x6, x3
  mov x7, x2
  bl fastpq_dsa_job_end_neon
  ldp x19, x20, [sp, #0]
  ldp x21, x22, [sp, #16]
  ldp x23, x24, [sp, #32]
  ldp x25, x26, [sp, #48]
  ldp x27, x28, [sp, #64]
  ldp x29, x30, [sp, #80]
  ldp d8, d9, [sp, #96]
  ldp d10, d11, [sp, #112]
  ldp d12, d13, [sp, #128]
  ldp d14, d15, [sp, #144]
  add sp, sp, #160
  .cfi_def_cfa 31, 0
  .cfi_restore 19
  .cfi_restore 20
  .cfi_restore 21
  .cfi_restore 22
  .cfi_restore 23
  .cfi_restore 24
  .cfi_restore 25
  .cfi_restore 26
  .cfi_restore 27
  .cfi_restore 28
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_mask_ntt17_with_neon

FASTP_TEXT fastpq_dsa_mask_head17_with_neon
/* The first NTT layers for the mask at x7, stored to x6. Each loop iteration has 3 rounds of the job. */
  .p2align 6
FASTP_STATIC fastpq_dsa_mask_head17_with_neon
  FASTP_ADR x13, Ldsa_neon_fields18
  ldp q1, q6, [x13]
  FASTP_ADR x8, Ldsa_neon_head
  movz x10, #4
  add x7, x7, #256
  add x11, x7, #256
  ldr q3, [x8]
  ldr q2, [x13, #32]
  .p2align 4
Lfastpq_dsa_mask_head17_with_neon_loop1:
  eor x15, x24, x26, ror #63
  ldr x27, [x21]
  ldr q18, [x8, #128]
  ldur q7, [x7, #140]
  ldr q29, [x7, #32]
  tbl v19.16b, {v29.16b}, v1.16b
  tbl v21.16b, {v7.16b}, v1.16b
  ldr q4, [x8, #128]
  ushl v13.4s, v19.4s, v2.4s
  eor x13, x22, x24, ror #63
  ldr x5, [x19, #304]
  ldr x9, [x19, #256]
  ldr q12, [x8, #128]
  ldur q20, [x7, #68]
  tbl v24.16b, {v20.16b}, v1.16b
  ushl v30.4s, v24.4s, v2.4s
  ldr x4, [x19, #208]
  ldr q0, [x8, #128]
  ldr q5, [x8, #128]
  ldur q26, [x7, #-220]
  ldr x14, [x19, #400]
  ldr x17, [x19, #352]
  eor x9, x13, x9, ror #19
  usra v5.4s, v30.4s, #14
  ldur q24, [x11, #-8]
  eor x12, x26, x23, ror #63
  eor x4, x12, x4
  ldur q9, [x7, #104]
  usra v0.4s, v13.4s, #14
  mul v25.4s, v0.4s, v3.s[2]
  eor x16, x25, x22, ror #63
  eor x28, x16, x14, ror #9
  eor x14, x23, x25, ror #63
  eor x5, x14, x5, ror #46
  ushl v27.4s, v21.4s, v2.4s
  ldr q28, [x8, #128]
  usra v12.4s, v27.4s, #14
  eor x17, x15, x17, ror #37
  bic x29, x5, x9, ror #63
  eor x29, x4, x29, ror #21
  eor x29, x29, x27
  bic x27, x17, x5, ror #42
  ldur q11, [x11, #-44]
  mul v31.4s, v5.4s, v3.s[2]
  ldr q16, [x8, #128]
  eor x27, x27, x9, ror #41
  stp x29, x27, [x20]
  ldur q10, [x7, #-256]
  tbl v29.16b, {v11.16b}, v1.16b
  mov x22, x29
  tbl v14.16b, {v26.16b}, v1.16b
  ror x23, x27, #43
  bic x27, x4, x28, ror #50
  ushl v14.4s, v14.4s, v2.4s
  bic x9, x9, x4, ror #44
  eor x27, x27, x17, ror #43
  eor x9, x9, x28, ror #30
  sqrdmulh v22.4s, v5.4s, v3.s[3]
  sub v11.4s, v31.4s, v22.4s
  shl v7.4s, v22.4s, #13
  tbl v26.16b, {v10.16b}, v1.16b
  ror x26, x9, #20
  sqrdmulh v27.4s, v12.4s, v3.s[3]
  ldr x4, [x19, #288]
  bic x29, x28, x17, ror #57
  ldr x17, [x19, #280]
  eor x5, x29, x5, ror #35
  eor x17, x16, x17, ror #44
  ldr x28, [x19, #384]
  sqrdmulh v19.4s, v0.4s, v3.s[3]
  str x9, [x20, #32]
  mov x25, x27
  stp x5, x27, [x20, #16]
  ldr x27, [x19, #336]
  ldr x9, [x19, #232]
  eor x4, x12, x4, ror #39
  eor x29, x14, x28, ror #62
  shl v10.4s, v7.4s, #10
  eor x9, x15, x9
  ushl v0.4s, v26.4s, v2.4s
  ldur q20, [x7, #-148]
  tbl v5.16b, {v20.16b}, v1.16b
  ushl v8.4s, v5.4s, v2.4s
  bic x28, x4, x17, ror #47
  shl v13.4s, v27.4s, #13
  ror x24, x5, #50
  ldur q21, [x7, #-184]
  usra v18.4s, v14.4s, #14
  eor x28, x28, x9, ror #39
  ldur q23, [x7, #-76]
  eor x5, x13, x27, ror #49
  bic x27, x5, x4, ror #42
  eor x27, x27, x17, ror #25
  stp x28, x27, [x20, #40]
  eor x23, x23, x27, ror #19
  bic x27, x9, x29, ror #31
  bic x9, x17, x9, ror #56
  tbl v20.16b, {v9.16b}, v1.16b
  bic x17, x29, x5, ror #16
  eor x9, x9, x29, ror #23
  ldr x29, [x19, #368]
  shl v14.4s, v13.4s, #10
  eor x22, x22, x28, ror #61
  str x9, [x20, #72]
  eor x28, x12, x29, ror #25
  ldr x29, [x19, #216]
  eor x26, x26, x9, ror #44
  usra v4.4s, v0.4s, #14
  ushl v17.4s, v20.4s, v2.4s
  eor x9, x13, x29, ror #43
  ldr x29, [x19, #312]
  mls v25.4s, v19.4s, v3.s[0]
  ldr q5, [x8, #128]
  eor x4, x17, x4, ror #58
  tbl v21.16b, {v21.16b}, v1.16b
  ldr x17, [x19, #264]
  eor x27, x27, x5, ror #47
  eor x5, x14, x17, ror #3
  mul v15.4s, v12.4s, v3.s[2]
  add v30.4s, v11.4s, v7.4s
  ldr q26, [x8, #128]
  ldur q19, [x11, #-80]
  sub v31.4s, v30.4s, v10.4s
  eor x25, x25, x27, ror #36
  usra v28.4s, v17.4s, #14
  stp x4, x27, [x20, #56]
  ldr x27, [x19, #360]
  ldr q22, [x8, #128]
  eor x17, x15, x29, ror #63
  bic x29, x17, x5, ror #19
  mul v11.4s, v28.4s, v3.s[2]
  add v30.4s, v18.4s, v31.4s
  sub v7.4s, v15.4s, v27.4s
  eor x24, x24, x4, ror #3
  eor x4, x16, x27, ror #28
  bic x27, x4, x17, ror #47
  eor x27, x27, x5, ror #2
  bic x5, x5, x9, ror #5
  eor x5, x5, x28, ror #52
  eor x29, x29, x9, ror #24
  bic x9, x9, x28, ror #47
  tbl v9.16b, {v19.16b}, v1.16b
  ldur q0, [x11, #28]
  bic x28, x28, x4, ror #10
  ushl v17.4s, v21.4s, v2.4s
  usra v16.4s, v17.4s, #14
  eor x23, x23, x27, ror #56
  sqrdmulh v20.4s, v28.4s, v3.s[3]
  eor x28, x28, x17, ror #57
  mls v11.4s, v20.4s, v3.s[0]
  str x5, [x20, #112]
  add v17.4s, v16.4s, v11.4s
  sub v27.4s, v18.4s, v31.4s
  eor x17, x9, x4, ror #57
  usra v5.4s, v8.4s, #14
  ushl v19.4s, v9.4s, v2.4s
  ldr q28, [x8, #128]
  eor x24, x24, x28, ror #46
  stp x29, x27, [x20, #80]
  add v6.4s, v7.4s, v13.4s
  tbl v24.16b, {v24.16b}, v1.16b
  ldr x27, [x19, #344]
  eor x26, x26, x5, ror #58
  ldr x9, [x19, #240]
  ldr x5, [x19, #296]
  ushl v10.4s, v29.4s, v2.4s
  ldr x4, [x19, #248]
  eor x4, x12, x4, ror #61
  sub v18.4s, v6.4s, v14.4s
  sub v7.4s, v5.4s, v18.4s
  eor x5, x13, x5, ror #56
  stp x28, x17, [x20, #96]
  bic x28, x5, x4, ror #38
  tbl v29.16b, {v23.16b}, v1.16b
  eor x25, x25, x17, ror #63
  eor x17, x14, x27, ror #8
  bic x27, x17, x5, ror #5
  eor x9, x16, x9, ror #20
  eor x27, x27, x4, ror #43
  bic x4, x4, x9, ror #9
  eor x28, x28, x9, ror #47
  stp x28, x27, [x20, #120]
  ldur q15, [x7, #-112]
  usra v26.4s, v19.4s, #14
  eor x22, x22, x29, ror #39
  eor x22, x22, x28, ror #54
  add v6.4s, v5.4s, v18.4s
  ldur q13, [x7, #-4]
  ldr x29, [x19, #392]
  sqrdmulh v12.4s, v26.4s, v3.s[3]
  usra v28.4s, v10.4s, #14
  tbl v0.16b, {v0.16b}, v1.16b
  tbl v15.16b, {v15.16b}, v1.16b
  ushl v18.4s, v15.4s, v2.4s
  mul v31.4s, v26.4s, v3.s[2]
  ldr x28, [x19, #224]
  eor x14, x14, x28, ror #50
  eor x28, x15, x29, ror #2
  bic x29, x28, x17, ror #41
  eor x23, x23, x27, ror #49
  ushl v26.4s, v24.4s, v2.4s
  ldr q23, [x8, #128]
  ldr x27, [x19, #320]
  bic x9, x9, x28, ror #35
  eor x29, x29, x5, ror #46
  eor x9, x9, x17, ror #12
  sqrdmulh v20.4s, v28.4s, v3.s[3]
  shl v9.4s, v20.4s, #13
  eor x4, x4, x28, ror #44
  eor x24, x24, x29, ror #8
  eor x26, x26, x4, ror #28
  ushl v14.4s, v29.4s, v2.4s
  str x4, [x20, #152]
  eor x25, x25, x9, ror #37
  sub v5.4s, v4.4s, v25.4s
  add v4.4s, v4.4s, v25.4s
  ldr q29, [x8, #128]
  eor x16, x16, x27, ror #58
  ldr x5, [x19, #328]
  mul v8.4s, v28.4s, v3.s[2]
  ldr x27, [x20]
  ldr x28, [x19, #272]
  eor x15, x15, x28, ror #36
  usra v23.4s, v26.4s, #14
  eor x5, x12, x5, ror #54
  sqrdmulh v15.4s, v23.4s, v3.s[3]
  shl v10.4s, v15.4s, #13
  sub v21.4s, v16.4s, v11.4s
  bic x4, x16, x15, ror #48
  eor x17, x4, x14, ror #41
  usra v22.4s, v14.4s, #14
  sub v25.4s, v8.4s, v20.4s
  stp x29, x9, [x20, #136]
  ldr x28, [x19, #376]
  eor x9, x13, x28, ror #23
  bic x13, x14, x9, ror #60
  ushl v11.4s, v0.4s, v2.4s
  eor x22, x22, x17, ror #25
  bic x4, x9, x5, ror #25
  bic x28, x5, x16, ror #2
  shl v16.4s, v9.4s, #10
  eor x12, x4, x16, ror #27
  add v25.4s, v25.4s, v9.4s
  sub v16.4s, v25.4s, v16.4s
  eor x29, x13, x5, ror #21
  stp x12, x29, [x20, #176]
  eor x4, x28, x15, ror #50
  eor x23, x23, x4, ror #23
  mls v31.4s, v12.4s, v3.s[0]
  ldur q20, [x7, #-40]
  tbl v20.16b, {v20.16b}, v1.16b
  eor x12, x24, x12, ror #62
  usra v29.4s, v11.4s, #14
  bic x5, x15, x14, ror #57
  ldr q25, [x8, #128]
  eor x15, x5, x9, ror #53
  ldr x9, [x20, #144]
  str x15, [x20, #192]
  ldr x28, [x20, #192]
  ldr q28, [x8, #128]
  tbl v13.16b, {v13.16b}, v1.16b
  ldr q26, [x8, #16]
  ldr x14, [x21, #8]
  mul v9.4s, v23.4s, v3.s[2]
  ldr x16, [x20, #96]
  add v23.4s, v22.4s, v16.4s
  eor x26, x26, x15, ror #9
  mul v19.4s, v23.4s, v26.s[0]
  eor x13, x12, x26, ror #63
  eor x9, x13, x9, ror #37
  sqrdmulh v24.4s, v29.4s, v3.s[3]
  eor x15, x26, x23, ror #63
  sub v9.4s, v9.4s, v15.4s
  add v9.4s, v9.4s, v10.4s
  stp x17, x4, [x20, #160]
  eor x17, x15, x27
  usra v25.4s, v18.4s, #14
  eor x25, x25, x29, ror #2
  eor x4, x23, x25, ror #63
  ldr x29, [x20, #48]
  ushl v12.4s, v20.4s, v2.4s
  sub v18.4s, v22.4s, v16.4s
  ushl v11.4s, v13.4s, v2.4s
  sqrdmulh v16.4s, v18.4s, v26.s[3]
  eor x16, x4, x16, ror #46
  eor x5, x22, x12, ror #63
  eor x12, x5, x29, ror #19
  bic x29, x16, x12, ror #63
  eor x29, x17, x29, ror #21
  eor x29, x29, x14
  mul v29.4s, v29.4s, v3.s[2]
  bic x27, x9, x16, ror #42
  usra v28.4s, v11.4s, #14
  eor x14, x25, x22, ror #63
  add v20.4s, v25.4s, v31.4s
  eor x27, x27, x12, ror #41
  bic x12, x12, x17, ror #44
  ror x23, x27, #43
  ldr q14, [x8, #128]
  eor x28, x14, x28, ror #9
  stp x29, x27, [x19, #208]
  sqrdmulh v0.4s, v23.4s, v26.s[1]
  bic x17, x17, x28, ror #50
  eor x27, x17, x9, ror #43
  ldr x17, [x20, #176]
  sqrdmulh v23.4s, v20.4s, v26.s[1]
  mls v29.4s, v24.4s, v3.s[0]
  add v24.4s, v28.4s, v29.4s
  sub v15.4s, v25.4s, v31.4s
  sub v25.4s, v28.4s, v29.4s
  mov x22, x29
  eor x12, x12, x28, ror #30
  str x12, [x19, #240]
  usra v14.4s, v12.4s, #14
  eor x29, x4, x17, ror #62
  ldr x17, [x20, #80]
  eor x17, x15, x17, ror #39
  sqrdmulh v13.4s, v24.4s, v26.s[1]
  shl v8.4s, v10.4s, #10
  mov x25, x27
  ror x26, x12, #20
  ldr x12, [x20, #24]
  bic x9, x28, x9, ror #57
  ldr x28, [x20, #128]
  eor x16, x9, x16, ror #35
  shl v22.4s, v23.4s, #13
  ldr x9, [x20, #72]
  shl v31.4s, v16.4s, #13
  mul v11.4s, v20.4s, v26.s[0]
  sub v28.4s, v9.4s, v8.4s
  stp x16, x27, [x19, #224]
  sub v11.4s, v11.4s, v23.4s
  add v10.4s, v14.4s, v28.4s
  ror x24, x16, #50
  eor x16, x5, x28, ror #49
  bic x27, x16, x17, ror #42
  sqrdmulh v8.4s, v10.4s, v26.s[1]
  eor x12, x13, x12
  eor x9, x14, x9, ror #44
  eor x27, x27, x9, ror #25
  eor x23, x23, x27, ror #19
  mls v19.4s, v0.4s, v3.s[0]
  bic x28, x17, x9, ror #47
  eor x28, x28, x12, ror #39
  bic x9, x9, x12, ror #56
  bic x12, x12, x29, ror #31
  mul v18.4s, v18.4s, v26.s[2]
  sub v28.4s, v14.4s, v28.4s
  add v12.4s, v11.4s, v22.4s
  stp x28, x27, [x19, #248]
  bic x27, x29, x16, ror #16
  eor x9, x9, x29, ror #23
  eor x16, x12, x16, ror #47
  ldr x12, [x20, #104]
  eor x12, x13, x12, ror #63
  shl v11.4s, v8.4s, #13
  str x9, [x19, #280]
  eor x29, x27, x17, ror #58
  eor x24, x24, x29, ror #3
  eor x26, x26, x9, ror #44
  ldr x17, [x20, #152]
  eor x17, x14, x17, ror #28
  stp x29, x16, [x19, #264]
  eor x25, x25, x16, ror #36
  ldr x29, [x20, #160]
  mul v29.4s, v10.4s, v26.s[0]
  ldr x27, [x20, #8]
  sub v18.4s, v18.4s, v16.4s
  eor x9, x5, x27, ror #43
  shl v22.4s, v22.4s, #10
  sub v23.4s, v12.4s, v22.4s
  sub v29.4s, v29.4s, v8.4s
  ldr x16, [x20, #56]
  eor x16, x4, x16, ror #3
  sqrdmulh v14.4s, v28.4s, v26.s[3]
  eor x22, x22, x28, ror #61
  shl v0.4s, v11.4s, #10
  mul v12.4s, v24.4s, v26.s[0]
  bic x27, x12, x16, ror #19
  shl v10.4s, v13.4s, #13
  ldr q9, [x8, #32]
  mul v16.4s, v25.4s, v26.s[2]
  add v18.4s, v18.4s, v31.4s
  eor x28, x15, x29, ror #25
  eor x29, x27, x9, ror #24
  bic x27, x17, x12, ror #47
  sub v22.4s, v30.4s, v19.4s
  add v19.4s, v30.4s, v19.4s
  eor x27, x27, x16, ror #2
  sqrdmulh v30.4s, v25.4s, v26.s[3]
  shl v25.4s, v30.4s, #13
  sub v24.4s, v12.4s, v13.4s
  shl v12.4s, v31.4s, #10
  stp x29, x27, [x19, #288]
  eor x23, x23, x27, ror #56
  mul v13.4s, v15.4s, v26.s[2]
  add v31.4s, v29.4s, v11.4s
  bic x27, x28, x17, ror #10
  eor x27, x27, x12, ror #57
  eor x24, x24, x27, ror #46
  bic x12, x16, x9, ror #5
  bic x9, x9, x28, ror #47
  eor x22, x22, x29, ror #39
  eor x28, x12, x28, ror #52
  ldr x29, [x20, #184]
  eor x12, x9, x17, ror #57
  ldr x17, [x20, #40]
  stp x27, x12, [x19, #304]
  shl v11.4s, v10.4s, #10
  sqrdmulh v20.4s, v15.4s, v26.s[3]
  sub v30.4s, v16.4s, v30.4s
  add v29.4s, v24.4s, v10.4s
  eor x25, x25, x12, ror #63
  ldr x9, [x20, #88]
  sub v24.4s, v29.4s, v11.4s
  eor x16, x5, x9, ror #56
  add v8.4s, v6.4s, v24.4s
  mul v11.4s, v28.4s, v26.s[2]
  mls v11.4s, v14.4s, v3.s[0]
  sub v0.4s, v31.4s, v0.4s
  add v28.4s, v17.4s, v0.4s
  sqrdmulh v29.4s, v28.4s, v9.s[1]
  sub v0.4s, v17.4s, v0.4s
  mul v31.4s, v28.4s, v9.s[0]
  sub v10.4s, v18.4s, v12.4s
  mul v12.4s, v8.4s, v9.s[0]
  ldr x12, [x20, #136]
  ldr x27, [x20, #32]
  sub v28.4s, v31.4s, v29.4s
  sub v6.4s, v6.4s, v24.4s
  eor x12, x4, x12, ror #8
  sqrdmulh v24.4s, v6.4s, v9.s[3]
  eor x29, x13, x29, ror #2
  sqrdmulh v18.4s, v8.4s, v9.s[1]
  eor x17, x15, x17, ror #61
  eor x9, x14, x27, ror #20
  bic x27, x12, x16, ror #5
  eor x27, x27, x17, ror #43
  str x28, [x19, #320]
  eor x26, x26, x28, ror #58
  bic x28, x16, x17, ror #38
  bic x17, x17, x9, ror #9
  eor x28, x28, x9, ror #47
  eor x17, x17, x29, ror #44
  stp x28, x27, [x19, #328]
  eor x22, x22, x28, ror #54
  bic x9, x9, x29, ror #35
  bic x28, x29, x12, ror #41
  shl v31.4s, v29.4s, #13
  eor x9, x9, x12, ror #12
  add v8.4s, v28.4s, v31.4s
  shl v16.4s, v25.4s, #10
  add v25.4s, v30.4s, v25.4s
  eor x28, x28, x16, ror #46
  stp x28, x9, [x19, #344]
  ldr x16, [x20, #168]
  ldr x12, [x20, #64]
  sub v29.4s, v25.4s, v16.4s
  add v17.4s, v4.4s, v23.4s
  eor x12, x13, x12, ror #36
  sqrdmulh v25.4s, v0.4s, v9.s[3]
  str x17, [x19, #360]
  eor x25, x25, x9, ror #37
  ldr x29, [x20, #16]
  mul v15.4s, v6.4s, v9.s[2]
  mls v12.4s, v18.4s, v3.s[0]
  add v6.4s, v19.4s, v12.4s
  ldr x9, [x20, #112]
  mls v13.4s, v20.4s, v3.s[0]
  sub v26.4s, v4.4s, v23.4s
  ldr x13, [x20, #120]
  sub v14.4s, v7.4s, v29.4s
  eor x23, x23, x27, ror #49
  eor x26, x26, x17, ror #28
  eor x17, x5, x16, ror #23
  eor x5, x4, x29, ror #50
  shl v31.4s, v31.4s, #10
  bic x4, x5, x17, ror #60
  eor x9, x14, x9, ror #58
  eor x24, x24, x28, ror #8
  bic x14, x9, x12, ror #48
  eor x29, x14, x5, ror #41
  eor x22, x22, x29, ror #25
  eor x15, x15, x13, ror #54
  sub v20.4s, v5.4s, v13.4s
  mul v0.4s, v0.4s, v9.s[2]
  add v28.4s, v7.4s, v29.4s
  bic x13, x17, x15, ror #25
  eor x13, x13, x9, ror #27
  sub v16.4s, v21.4s, v11.4s
  ldr x27, [x21, #16]
  bic x16, x15, x9, ror #2
  add v13.4s, v5.4s, v13.4s
  sub v18.4s, v19.4s, v12.4s
  shl v9.4s, v25.4s, #13
  ldr q12, [x8, #64]
  eor x16, x16, x12, ror #50
  eor x14, x4, x15, ror #21
  shl v4.4s, v9.4s, #10
  eor x23, x23, x16, ror #23
  bic x5, x12, x5, ror #57
  mls v15.4s, v24.4s, v3.s[0]
  sub v24.4s, v27.4s, v10.4s
  ldr q30, [x8, #48]
  mul v29.4s, v14.4s, v30.s[2]
  ldr x12, [x19, #208]
  stp x29, x16, [x19, #368]
  sqrdmulh v23.4s, v14.4s, v30.s[3]
  eor x15, x5, x17, ror #53
  str x15, [x19, #400]
  ldr x28, [x19, #400]
  add v14.4s, v21.4s, v11.4s
  stp x13, x14, [x19, #384]
  eor x25, x25, x14, ror #2
  sub v25.4s, v0.4s, v25.4s
  sqrdmulh v11.4s, v28.4s, v30.s[1]
  shl v0.4s, v11.4s, #13
  sqrdmulh v7.4s, v16.4s, v30.s[3]
  eor x24, x24, x13, ror #62
  ldr x29, [x19, #352]
  ldr x13, [x19, #256]
  mul v5.4s, v28.4s, v30.s[0]
  add v10.4s, v27.4s, v10.4s
  eor x26, x26, x15, ror #9
  add v19.4s, v25.4s, v9.4s
  sub v25.4s, v29.4s, v23.4s
  eor x15, x26, x23, ror #63
  eor x12, x15, x12
  eor x4, x22, x24, ror #63
  sub v9.4s, v19.4s, v4.4s
  eor x17, x23, x25, ror #63
  sub v27.4s, v8.4s, v31.4s
  sub v8.4s, v5.4s, v11.4s
  mul v21.4s, v14.4s, v30.s[0]
  ldr x5, [x19, #304]
  eor x16, x17, x5, ror #46
  eor x14, x24, x26, ror #63
  add x11, x11, #9
  eor x9, x14, x29, ror #37
  shl v11.4s, v23.4s, #13
  eor x13, x4, x13, ror #19
  bic x29, x16, x13, ror #63
  eor x29, x12, x29, ror #21
  bic x5, x9, x16, ror #42
  eor x5, x5, x13, ror #41
  bic x13, x13, x12, ror #44
  ror x23, x5, #43
  eor x27, x29, x27
  sqrdmulh v5.4s, v14.4s, v30.s[1]
  add v28.4s, v17.4s, v27.4s
  stp x27, x5, [x20]
  eor x5, x25, x22, ror #63
  eor x29, x5, x28, ror #9
  mul v4.4s, v6.4s, v12.s[0]
  bic x12, x12, x29, ror #50
  shl v29.4s, v11.4s, #10
  mov x22, x27
  sub v17.4s, v17.4s, v27.4s
  add v14.4s, v25.4s, v11.4s
  bic x27, x29, x9, ror #57
  ldr x28, [x19, #232]
  eor x13, x13, x29, ror #30
  str x13, [x20, #32]
  sqrdmulh v19.4s, v6.4s, v12.s[1]
  eor x29, x12, x9, ror #43
  ldr x9, [x19, #288]
  sqrdmulh v6.4s, v18.4s, v12.s[3]
  add x7, x7, #9
  ldr q23, [x8, #80]
  eor x12, x27, x16, ror #35
  stp x12, x29, [x20, #16]
  ror x26, x13, #20
  shl v27.4s, v5.4s, #13
  sub v31.4s, v21.4s, v5.4s
  ror x24, x12, #50
  add v5.4s, v8.4s, v0.4s
  ldr x16, [x19, #336]
  mul v12.4s, v18.4s, v12.s[2]
  sub v25.4s, v14.4s, v29.4s
  eor x12, x14, x28
  eor x13, x15, x9, ror #39
  ldr x27, [x19, #384]
  shl v11.4s, v27.4s, #10
  ldr x28, [x19, #280]
  eor x16, x4, x16, ror #49
  mov x25, x29
  eor x9, x5, x28, ror #44
  eor x29, x17, x27, ror #62
  bic x28, x13, x9, ror #47
  eor x28, x28, x12, ror #39
  eor x22, x22, x28, ror #61
  bic x27, x16, x13, ror #42
  eor x27, x27, x9, ror #25
  mls v4.4s, v19.4s, v3.s[0]
  add v27.4s, v31.4s, v27.4s
  ldr q8, [x8, #96]
  mul v16.4s, v16.4s, v30.s[2]
  shl v14.4s, v6.4s, #13
  stp x28, x27, [x20, #40]
  sub v30.4s, v27.4s, v11.4s
  shl v27.4s, v0.4s, #10
  sub v19.4s, v5.4s, v27.4s
  bic x28, x12, x29, ror #31
  sub v29.4s, v26.4s, v9.4s
  bic x9, x9, x12, ror #56
  ldr x12, [x19, #264]
  add v31.4s, v10.4s, v19.4s
  sub v0.4s, v12.4s, v6.4s
  add v18.4s, v22.4s, v15.4s
  eor x28, x28, x16, ror #47
  sqrdmulh v5.4s, v18.4s, v23.s[1]
  bic x16, x29, x16, ror #16
  sub v22.4s, v22.4s, v15.4s
  eor x13, x16, x13, ror #58
  mul v21.4s, v18.4s, v23.s[0]
  sub v19.4s, v10.4s, v19.4s
  eor x23, x23, x27, ror #19
  mls v16.4s, v7.4s, v3.s[0]
  ldr q6, [x8, #112]
  eor x24, x24, x13, ror #3
  shl v10.4s, v14.4s, #10
  eor x27, x9, x29, ror #23
  ldr x29, [x19, #312]
  eor x26, x26, x27, ror #44
  ldr x9, [x19, #216]
  shl v12.4s, v5.4s, #13
  add v27.4s, v26.4s, v9.4s
  eor x25, x25, x28, ror #36
  stp x13, x28, [x20, #56]
  sub v21.4s, v21.4s, v5.4s
  eor x16, x17, x12, ror #3
  add v0.4s, v0.4s, v14.4s
  add v5.4s, v24.4s, v25.4s
  eor x9, x4, x9, ror #43
  sub v11.4s, v28.4s, v4.4s
  sqrdmulh v18.4s, v31.4s, v8.s[1]
  eor x12, x14, x29, ror #63
  bic x29, x12, x16, ror #19
  ldr x13, [x19, #360]
  eor x29, x29, x9, ror #24
  eor x13, x5, x13, ror #28
  ldr x28, [x19, #368]
  mul v26.4s, v31.4s, v8.s[0]
  str x27, [x20, #72]
  bic x27, x13, x12, ror #47
  eor x27, x27, x16, ror #2
  stp x29, x27, [x20, #80]
  sub v7.4s, v26.4s, v18.4s
  bic x16, x16, x9, ror #5
  add v14.4s, v20.4s, v16.4s
  eor x23, x23, x27, ror #56
  shl v26.4s, v12.4s, #10
  sub v31.4s, v24.4s, v25.4s
  shl v25.4s, v18.4s, #13
  add x21, x21, #24
  sub v24.4s, v20.4s, v16.4s
  mul v20.4s, v22.4s, v23.s[2]
  ldr x27, [x19, #392]
  eor x22, x22, x29, ror #39
  eor x29, x14, x27, ror #2
  eor x27, x15, x28, ror #25
  bic x28, x9, x27, ror #47
  bic x9, x27, x13, ror #10
  eor x12, x9, x12, ror #57
  eor x13, x28, x13, ror #57
  eor x28, x16, x27, ror #52
  add v4.4s, v28.4s, v4.4s
  sqrdmulh v28.4s, v5.4s, v6.s[1]
  ldr x9, [x19, #240]
  eor x24, x24, x12, ror #46
  ldr x27, [x19, #248]
  stp x12, x13, [x20, #96]
  ldr x12, [x19, #344]
  eor x12, x17, x12, ror #8
  eor x26, x26, x28, ror #58
  stp q4, q11, [x6]
  ldr x16, [x19, #296]
  str x28, [x20, #112]
  eor x16, x4, x16, ror #56
  bic x28, x12, x16, ror #5
  sqrdmulh v9.4s, v22.4s, v23.s[3]
  mls v20.4s, v9.4s, v3.s[0]
  sub v23.4s, v13.4s, v30.4s
  add v9.4s, v7.4s, v25.4s
  eor x25, x25, x13, ror #63
  eor x13, x15, x27, ror #61
  mul v15.4s, v5.4s, v6.s[0]
  add v12.4s, v21.4s, v12.4s
  eor x9, x5, x9, ror #20
  sub v15.4s, v15.4s, v28.4s
  eor x27, x28, x13, ror #43
  bic x28, x16, x13, ror #38
  bic x13, x13, x9, ror #9
  sub v21.4s, v12.4s, v26.4s
  shl v5.4s, v28.4s, #13
  shl v11.4s, v25.4s, #10
  mul v4.4s, v19.4s, v8.s[2]
  eor x28, x28, x9, ror #47
  bic x9, x9, x29, ror #35
  add v16.4s, v13.4s, v30.4s
  stp x28, x27, [x20, #120]
  eor x22, x22, x28, ror #54
  eor x23, x23, x27, ror #49
  bic x27, x29, x12, ror #41
  ldr x28, [x19, #320]
  eor x16, x27, x16, ror #46
  eor x12, x9, x12, ror #12
  eor x25, x25, x12, ror #37
  eor x27, x5, x28, ror #58
  sqrdmulh v30.4s, v31.4s, v6.s[3]
  sub v18.4s, v29.4s, v20.4s
  sub v10.4s, v0.4s, v10.4s
  sub v25.4s, v9.4s, v11.4s
  ldr x9, [x19, #328]
  add v29.4s, v29.4s, v20.4s
  eor x13, x13, x29, ror #44
  sqrdmulh v12.4s, v19.4s, v8.s[3]
  eor x9, x15, x9, ror #54
  stp x16, x12, [x20, #136]
  add v22.4s, v16.4s, v25.4s
  ldr x12, [x19, #224]
  eor x17, x17, x12, ror #50
  shl v28.4s, v30.4s, #13
  ldr x15, [x19, #376]
  eor x15, x4, x15, ror #23
  mls v4.4s, v12.4s, v3.s[0]
  ldr x28, [x19, #272]
  bic x4, x17, x15, ror #60
  bic x5, x15, x9, ror #25
  eor x5, x5, x27, ror #27
  add v8.4s, v17.4s, v10.4s
  stp q29, q18, [x6, #96]
  eor x24, x24, x16, ror #8
  eor x12, x14, x28, ror #36
  bic x14, x27, x12, ror #48
  sub v12.4s, v27.4s, v21.4s
  add x16, x19, #208
  sub x19, x20, #208
  eor x14, x14, x17, ror #41
  add v19.4s, v27.4s, v21.4s
  add v26.4s, v23.4s, v4.4s
  stp q19, q12, [x6, #64]
  str x13, [x20, #152]
  eor x24, x24, x5, ror #62
  eor x4, x4, x9, ror #21
  bic x28, x12, x17, ror #57
  stp x5, x4, [x20, #176]
  bic x17, x9, x27, ror #2
  shl v27.4s, v28.4s, #10
  eor x29, x17, x12, ror #50
  add v0.4s, v15.4s, v5.4s
  mul v12.4s, v31.4s, v6.s[2]
  sub v29.4s, v12.4s, v30.4s
  shl v6.4s, v5.4s, #10
  sub v15.4s, v0.4s, v6.4s
  sub v18.4s, v14.4s, v15.4s
  sub v21.4s, v16.4s, v25.4s
  sub v6.4s, v17.4s, v10.4s
  add v20.4s, v29.4s, v28.4s
  sub v9.4s, v20.4s, v27.4s
  sub v31.4s, v24.4s, v9.4s
  stp q8, q6, [x6, #32]
  eor x15, x28, x15, ror #53
  str x15, [x20, #192]
  add v27.4s, v24.4s, v9.4s
  stp q27, q31, [x6, #224]
  add v5.4s, v14.4s, v15.4s
  stp q5, q18, [x6, #192]
  eor x27, x26, x13, ror #28
  stp x14, x29, [x20, #160]
  eor x22, x22, x14, ror #25
  eor x23, x23, x29, ror #23
  eor x26, x27, x15, ror #9
  sub v10.4s, v23.4s, v4.4s
  stp q22, q21, [x6, #128]
  eor x25, x25, x4, ror #2
  stp q26, q10, [x6, #160]
  add x6, x6, #256
  mov x20, x16
  subs x10, x10, #1
  b.ne Lfastpq_dsa_mask_head17_with_neon_loop1
  ret
FASTP_END fastpq_dsa_mask_head17_with_neon

FASTP_TEXT fastpq_dsa_commit_end16_neon
/* With b = w + gamma2 modulo q in [0, q), r1 = floor((b - 1) / 2 gamma2), or 0 for b = 0, and r0 + gamma2 = b - r1 2 gamma2:
 * the last interval needs no case of its own. From -w at x8 to w1 at x6 and low at x7. */
  .p2align 6
FASTP_STATIC fastpq_dsa_commit_end16_neon
  movz w9, #57089
  movz w13, #65472
  movz w12, #65280
  movk w12, #3, lsl #16
  dup v1.4s, w12
  dup v0.8h, w13
  movz w11, #256
  movk w11, #4100, lsl #16
  movk w9, #131, lsl #16
  dup v3.4s, w11
  dup v2.4s, w9
  movz x13, #8
  .p2align 4
Lfastpq_dsa_commit_end16_neon_loop1:
  ldp q23, q30, [x8]
  sub v6.4s, v1.4s, v30.4s
  sub v28.4s, v2.4s, v30.4s
  umin v6.4s, v6.4s, v28.4s
  sub v16.4s, v1.4s, v23.4s
  ldp q5, q30, [x8, #256]
  sub v21.4s, v2.4s, v23.4s
  sub v17.4s, v2.4s, v30.4s
  sub v19.4s, v1.4s, v30.4s
  ldp q25, q31, [x8, #768]
  umin v20.4s, v16.4s, v21.4s
  sqdmulh v16.4s, v20.4s, v3.4s
  sub v4.4s, v1.4s, v25.4s
  sqdmulh v26.4s, v6.4s, v3.4s
  umin v17.4s, v19.4s, v17.4s
  sub v22.4s, v2.4s, v5.4s
  sub v27.4s, v1.4s, v5.4s
  ldp q29, q30, [x8, #512]
  sqdmulh v21.4s, v17.4s, v3.4s
  uzp2 v19.8h, v26.8h, v21.8h
  sub v28.4s, v1.4s, v29.4s
  sub v24.4s, v2.4s, v29.4s
  sub v25.4s, v2.4s, v25.4s
  umin v23.4s, v27.4s, v22.4s
  sqdmulh v22.4s, v23.4s, v3.4s
  umin v7.4s, v28.4s, v24.4s
  sqdmulh v28.4s, v7.4s, v3.4s
  umin v27.4s, v4.4s, v25.4s
  sqdmulh v26.4s, v27.4s, v3.4s
  sub v21.4s, v2.4s, v31.4s
  sub v29.4s, v1.4s, v31.4s
  uzp2 v31.8h, v28.8h, v26.8h
  shl v4.8h, v31.8h, #3
  umin v25.4s, v29.4s, v21.4s
  uzp2 v5.8h, v16.8h, v22.8h
  sub v16.4s, v2.4s, v30.4s
  shl v29.8h, v19.8h, #3
  sub v28.4s, v1.4s, v30.4s
  umin v21.4s, v28.4s, v16.4s
  sqdmulh v18.4s, v21.4s, v3.4s
  sqdmulh v26.4s, v25.4s, v3.4s
  uzp2 v22.8h, v18.8h, v26.8h
  shl v24.8h, v22.8h, #3
  umlsl2 v17.4s, v29.8h, v0.8h
  umlsl2 v25.4s, v24.8h, v0.8h
  shl v30.8h, v5.8h, #3
  umlsl2 v23.4s, v30.8h, v0.8h
  umlsl v6.4s, v29.4h, v0.4h
  umlsl v20.4s, v30.4h, v0.4h
  uzp1 v31.16b, v5.16b, v31.16b
  stp q20, q23, [x7], #32
  umlsl2 v27.4s, v4.8h, v0.8h
  umlsl v7.4s, v4.4h, v0.4h
  stp q7, q27, [x7], #32
  stp q6, q17, [x7], #32
  add x8, x8, #32
  uzp1 v27.16b, v19.16b, v22.16b
  uzp2 v18.16b, v31.16b, v27.16b
  uzp1 v16.16b, v31.16b, v27.16b
  sli v16.16b, v18.16b, #4
  str q16, [x6], #16
  umlsl v21.4s, v24.4h, v0.4h
  stp q21, q25, [x7], #32
  subs x13, x13, #1
  b.ne Lfastpq_dsa_commit_end16_neon_loop1
  ret
FASTP_END fastpq_dsa_commit_end16_neon

FASTP_TEXT fastpq_dsa_verify_end16_neon
/* With a = w modulo q, u = floor((a - 1) / gamma2) modulo 2m indexes the half interval, and UseHint returns
 * ((u xor h) + 1) >> 1 modulo m. With b = -w modulo q, u = 2m - 1 - floor((max(b, 1) - 1) / gamma2).
 * From -w at x7 to w1 at x6, which holds the hints on entry. For public data. */
  .p2align 6
FASTP_STATIC fastpq_dsa_verify_end16_neon
  movz w8, #57345
  movz w9, #512
  ldp q0, q1, [x6]
  movi v2.16b, #1
  FASTP_ADR x10, Ldsa_neon_bits
  movi v3.16b, #2
  movz x11, #8
  movk w8, #127, lsl #16
  movk w9, #8200, lsl #16
  movi v4.16b, #31
  dup v6.4s, w8
  dup v7.4s, w9
  ldp q17, q16, [x10]
  .p2align 4
Lfastpq_dsa_verify_end16_neon_loop1:
  ldp q18, q19, [x7]
  ldp q20, q21, [x7, #256]
  ldp q22, q23, [x7, #512]
  ldp q24, q25, [x7, #768]
  add v26.4s, v18.4s, v6.4s
  add v27.4s, v20.4s, v6.4s
  add x7, x7, #32
  umin v18.4s, v18.4s, v26.4s
  add v28.4s, v22.4s, v6.4s
  umin v20.4s, v20.4s, v27.4s
  sqdmulh v18.4s, v18.4s, v7.4s
  add v29.4s, v24.4s, v6.4s
  umin v22.4s, v22.4s, v28.4s
  sqdmulh v20.4s, v20.4s, v7.4s
  add v30.4s, v19.4s, v6.4s
  umin v24.4s, v24.4s, v29.4s
  sqdmulh v22.4s, v22.4s, v7.4s
  add v31.4s, v21.4s, v6.4s
  umin v19.4s, v19.4s, v30.4s
  sqdmulh v24.4s, v24.4s, v7.4s
  add v5.4s, v23.4s, v6.4s
  umin v21.4s, v21.4s, v31.4s
  sqdmulh v19.4s, v19.4s, v7.4s
  add v26.4s, v25.4s, v6.4s
  umin v23.4s, v23.4s, v5.4s
  sqdmulh v21.4s, v21.4s, v7.4s
  umin v25.4s, v25.4s, v26.4s
  sqdmulh v23.4s, v23.4s, v7.4s
  uzp2 v27.8h, v18.8h, v20.8h
  uzp2 v28.8h, v22.8h, v24.8h
  sqdmulh v25.4s, v25.4s, v7.4s
  tbl v29.16b, {v0.16b, v1.16b}, v17.16b
  add v17.16b, v17.16b, v3.16b
  uzp1 v30.16b, v27.16b, v28.16b
  cmtst v31.16b, v29.16b, v16.16b
  sub v5.16b, v4.16b, v30.16b
  uzp2 v26.8h, v19.8h, v21.8h
  uzp2 v18.8h, v23.8h, v25.8h
  ushr v20.16b, v31.16b, #7
  tbl v22.16b, {v0.16b, v1.16b}, v17.16b
  uzp1 v24.16b, v26.16b, v18.16b
  eor v27.16b, v5.16b, v20.16b
  cmtst v28.16b, v22.16b, v16.16b
  sub v29.16b, v4.16b, v24.16b
  uhadd v5.16b, v27.16b, v2.16b
  ushr v30.16b, v28.16b, #7
  add v17.16b, v17.16b, v3.16b
  eor v19.16b, v29.16b, v30.16b
  uhadd v29.16b, v19.16b, v2.16b
  uzp1 v21.16b, v5.16b, v29.16b
  uzp2 v23.16b, v5.16b, v29.16b
  sli v21.16b, v23.16b, #4
  str q21, [x6], #16
  subs x11, x11, #1
  b.ne Lfastpq_dsa_verify_end16_neon_loop1
  ret
FASTP_END fastpq_dsa_verify_end16_neon

FASTP_TEXT fastpq_dsa_mask_ntt19_neon
/* The negated NTT of a mask, bounded by 4.2 q in absolute value. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_mask_ntt19_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  FASTP_ADR x15, Ldsa_neon_fields20
  ldp q0, q1, [x15]
  movz x6, #16
  ldr q2, [x15, #32]
  FASTP_ADR x4, Ldsa_neon_head
  add x5, x2, #1024
  .p2align 4
Lfastpq_dsa_mask_ntt19_neon_loop1:
  ldr q4, [x1]
  ldur q24, [x1, #24]
  ldur q17, [x1, #10]
  ldur q16, [x1, #20]
  tbl v4.16b, {v4.16b}, v0.16b
  ushl v13.4s, v4.4s, v2.4s
  tbl v21.16b, {v16.16b}, v0.16b
  ushl v28.4s, v21.4s, v2.4s
  tbl v21.16b, {v17.16b}, v0.16b
  ushl v3.4s, v21.4s, v2.4s
  ldr q23, [x4, #144]
  usra v23.4s, v3.4s, #12
  ldr q9, [x4, #144]
  ldr q11, [x4, #144]
  usra v9.4s, v13.4s, #12
  stp q9, q23, [x5], #32
  usra v11.4s, v28.4s, #12
  ldr q8, [x4, #144]
  tbl v13.16b, {v24.16b}, v1.16b
  ushl v25.4s, v13.4s, v2.4s
  usra v8.4s, v25.4s, #12
  stp q11, q8, [x5], #32
  add x1, x1, #40
  subs x6, x6, #1
  b.ne Lfastpq_dsa_mask_ntt19_neon_loop1
  mov x6, x2
  add x7, x2, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x2
  bl fastpq_dsa_forward_tail_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_mask_ntt19_neon

FASTP_TEXT fastpq_dsa_mask_ntt19_with_neon
/* The negated NTT of a mask, bounded by 4.2 q in absolute value. With a job. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_mask_ntt19_with_neon
  sub sp, sp, #160
  .cfi_def_cfa 31, 160
  stp x19, x20, [sp, #0]
  stp x21, x22, [sp, #16]
  stp x23, x24, [sp, #32]
  stp x25, x26, [sp, #48]
  stp x27, x28, [sp, #64]
  stp x29, x30, [sp, #80]
  stp d8, d9, [sp, #96]
  stp d10, d11, [sp, #112]
  stp d12, d13, [sp, #128]
  stp d14, d15, [sp, #144]
  .cfi_offset 19, -160
  .cfi_offset 20, -152
  .cfi_offset 21, -144
  .cfi_offset 22, -136
  .cfi_offset 23, -128
  .cfi_offset 24, -120
  .cfi_offset 25, -112
  .cfi_offset 26, -104
  .cfi_offset 27, -96
  .cfi_offset 28, -88
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x6, x4
  mov x7, x3
  mov x8, x2
  bl fastpq_dsa_job_begin_neon
  mov x2, x5
  sub x6, x19, #3680
  mov x7, x1
  bl fastpq_dsa_mask_head19_with_neon
  mov x6, x0
  sub x7, x19, #3680
  bl fastpq_dsa_forward_tail_with_neon
  mov x6, x3
  mov x7, x2
  bl fastpq_dsa_job_end_neon
  ldp x19, x20, [sp, #0]
  ldp x21, x22, [sp, #16]
  ldp x23, x24, [sp, #32]
  ldp x25, x26, [sp, #48]
  ldp x27, x28, [sp, #64]
  ldp x29, x30, [sp, #80]
  ldp d8, d9, [sp, #96]
  ldp d10, d11, [sp, #112]
  ldp d12, d13, [sp, #128]
  ldp d14, d15, [sp, #144]
  add sp, sp, #160
  .cfi_def_cfa 31, 0
  .cfi_restore 19
  .cfi_restore 20
  .cfi_restore 21
  .cfi_restore 22
  .cfi_restore 23
  .cfi_restore 24
  .cfi_restore 25
  .cfi_restore 26
  .cfi_restore 27
  .cfi_restore 28
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_mask_ntt19_with_neon

FASTP_TEXT fastpq_dsa_mask_head19_with_neon
/* The first NTT layers for the mask at x7, stored to x6. Each loop iteration has 3 rounds of the job. */
  .p2align 6
FASTP_STATIC fastpq_dsa_mask_head19_with_neon
  add x7, x7, #256
  FASTP_ADR x9, Ldsa_neon_fields20
  FASTP_ADR x8, Ldsa_neon_head
  ldr q3, [x8]
  movz x10, #4
  ldp q1, q11, [x9]
  add x11, x7, #256
  ldr q2, [x9, #32]
  .p2align 4
Lfastpq_dsa_mask_head19_with_neon_loop1:
  ldr x16, [x19, #304]
  ldr x4, [x19, #208]
  ldr q28, [x8, #144]
  ldur q18, [x7, #104]
  eor x12, x26, x23, ror #63
  tbl v29.16b, {v18.16b}, v1.16b
  ushl v7.4s, v29.4s, v2.4s
  ldur q13, [x7, #184]
  ldr q10, [x8, #144]
  ldr q4, [x8, #144]
  ldur q20, [x7, #-216]
  ldr q16, [x7, #64]
  usra v10.4s, v7.4s, #12
  tbl v29.16b, {v13.16b}, v1.16b
  ldr x28, [x21]
  eor x4, x12, x4
  ldr x29, [x19, #256]
  eor x13, x22, x24, ror #63
  eor x14, x23, x25, ror #63
  ushl v7.4s, v29.4s, v2.4s
  tbl v19.16b, {v16.16b}, v1.16b
  eor x5, x14, x16, ror #46
  eor x9, x13, x29, ror #19
  bic x29, x5, x9, ror #63
  usra v4.4s, v7.4s, #12
  eor x29, x4, x29, ror #21
  tbl v13.16b, {v20.16b}, v1.16b
  mul v27.4s, v10.4s, v3.s[2]
  eor x29, x29, x28
  sqrdmulh v29.4s, v10.4s, v3.s[3]
  eor x16, x25, x22, ror #63
  ldur q31, [x7, #-176]
  eor x15, x24, x26, ror #63
  ldr x27, [x19, #352]
  ldr q25, [x11, #48]
  eor x17, x15, x27, ror #37
  ldr x27, [x19, #400]
  bic x28, x17, x5, ror #42
  ldur q21, [x7, #-256]
  eor x28, x28, x9, ror #41
  ror x23, x28, #43
  stp x29, x28, [x20]
  eor x28, x16, x27, ror #9
  bic x27, x4, x28, ror #50
  mov x22, x29
  bic x29, x28, x17, ror #57
  eor x5, x29, x5, ror #35
  ror x24, x5, #50
  bic x9, x9, x4, ror #44
  tbl v26.16b, {v21.16b}, v1.16b
  ushl v9.4s, v19.4s, v2.4s
  ldr q10, [x7, #144]
  ldr x4, [x19, #280]
  ldr q11, [x8, #144]
  usra v11.4s, v9.4s, #12
  tbl v0.16b, {v10.16b}, v1.16b
  sub v14.4s, v27.4s, v29.4s
  eor x29, x27, x17, ror #43
  ushl v8.4s, v0.4s, v2.4s
  stp x5, x29, [x20, #16]
  eor x9, x9, x28, ror #30
  shl v15.4s, v29.4s, #13
  ldr x28, [x19, #232]
  ror x26, x9, #20
  ushl v20.4s, v26.4s, v2.4s
  eor x17, x16, x4, ror #44
  usra v28.4s, v8.4s, #12
  ldr x27, [x19, #288]
  ldr x5, [x19, #336]
  eor x5, x13, x5, ror #49
  eor x4, x12, x27, ror #39
  mov x25, x29
  ldr x29, [x19, #384]
  str x9, [x20, #32]
  ushl v7.4s, v13.4s, v2.4s
  mul v10.4s, v4.4s, v3.s[2]
  eor x9, x15, x28
  bic x28, x4, x17, ror #47
  bic x27, x5, x4, ror #42
  eor x27, x27, x17, ror #25
  sqrdmulh v17.4s, v11.4s, v3.s[3]
  eor x28, x28, x9, ror #39
  eor x22, x22, x28, ror #61
  ldr q16, [x8, #144]
  eor x23, x23, x27, ror #19
  mul v26.4s, v11.4s, v3.s[2]
  tbl v23.16b, {v25.16b}, v1.16b
  stp x28, x27, [x20, #40]
  eor x29, x14, x29, ror #62
  bic x27, x9, x29, ror #31
  add v9.4s, v14.4s, v15.4s
  eor x27, x27, x5, ror #47
  usra v16.4s, v20.4s, #12
  tbl v5.16b, {v31.16b}, v1.16b
  mls v26.4s, v17.4s, v3.s[0]
  bic x28, x29, x5, ror #16
  eor x4, x28, x4, ror #58
  shl v18.4s, v15.4s, #10
  ldr x5, [x19, #264]
  eor x24, x24, x4, ror #3
  sqrdmulh v0.4s, v28.4s, v3.s[3]
  ldur q22, [x11, #8]
  bic x9, x17, x9, ror #56
  ldr x17, [x19, #312]
  tbl v30.16b, {v22.16b}, v1.16b
  eor x29, x9, x29, ror #23
  mul v12.4s, v28.4s, v3.s[2]
  ldr x28, [x19, #368]
  eor x28, x12, x28, ror #25
  ldr x9, [x19, #360]
  sub v21.4s, v9.4s, v18.4s
  str x29, [x20, #72]
  ushl v24.4s, v5.4s, v2.4s
  ldur q19, [x7, #-96]
  ldr q17, [x8, #144]
  usra v17.4s, v7.4s, #12
  eor x25, x25, x27, ror #36
  sub v5.4s, v16.4s, v26.4s
  eor x5, x14, x5, ror #3
  ldr q11, [x8, #144]
  sqrdmulh v18.4s, v4.4s, v3.s[3]
  mls v12.4s, v0.4s, v3.s[0]
  shl v7.4s, v18.4s, #13
  shl v13.4s, v7.4s, #10
  ldr q9, [x8, #144]
  ldur q8, [x7, #-136]
  eor x17, x15, x17, ror #63
  stp x4, x27, [x20, #56]
  sub v27.4s, v17.4s, v21.4s
  eor x4, x16, x9, ror #28
  bic x27, x4, x17, ror #47
  eor x27, x27, x5, ror #2
  ldr x9, [x19, #216]
  eor x26, x26, x29, ror #44
  eor x23, x23, x27, ror #56
  bic x29, x17, x5, ror #19
  eor x9, x13, x9, ror #43
  eor x29, x29, x9, ror #24
  eor x22, x22, x29, ror #39
  add v4.4s, v16.4s, v26.4s
  ldur q0, [x11, #-32]
  stp x29, x27, [x20, #80]
  ldr x27, [x19, #248]
  bic x29, x9, x28, ror #47
  eor x29, x29, x4, ror #57
  sub v20.4s, v10.4s, v18.4s
  bic x4, x28, x4, ror #10
  ldr q15, [x8, #144]
  ldr q18, [x8, #144]
  bic x5, x5, x9, ror #5
  usra v9.4s, v24.4s, #12
  eor x17, x4, x17, ror #57
  tbl v31.16b, {v8.16b}, v1.16b
  eor x24, x24, x17, ror #46
  ldr q28, [x8, #144]
  ushl v29.4s, v31.4s, v2.4s
  eor x4, x12, x27, ror #61
  ldr x9, [x19, #296]
  usra v18.4s, v29.4s, #12
  stp x17, x29, [x20, #96]
  ldr x27, [x19, #344]
  ushl v8.4s, v30.4s, v2.4s
  ldur q6, [x7, #-56]
  eor x25, x25, x29, ror #63
  eor x29, x5, x28, ror #52
  eor x5, x13, x9, ror #56
  eor x17, x14, x27, ror #8
  bic x27, x17, x5, ror #5
  add v30.4s, v17.4s, v21.4s
  ldr q26, [x8, #144]
  usra v26.4s, v8.4s, #12
  eor x27, x27, x4, ror #43
  str x29, [x20, #112]
  ldr x9, [x19, #240]
  ldur q8, [x11, #88]
  bic x28, x5, x4, ror #38
  tbl v25.16b, {v6.16b}, v1.16b
  eor x23, x23, x27, ror #49
  eor x9, x16, x9, ror #20
  bic x4, x4, x9, ror #9
  tbl v21.16b, {v0.16b}, v1.16b
  add v31.4s, v20.4s, v7.4s
  eor x26, x26, x29, ror #58
  ushl v23.4s, v23.4s, v2.4s
  ushl v24.4s, v21.4s, v2.4s
  eor x28, x28, x9, ror #47
  sub v22.4s, v31.4s, v13.4s
  sub v21.4s, v9.4s, v12.4s
  sub v7.4s, v18.4s, v22.4s
  ldr x29, [x19, #392]
  eor x29, x15, x29, ror #2
  eor x22, x22, x28, ror #54
  stp x28, x27, [x20, #120]
  ldr x28, [x19, #328]
  bic x9, x9, x29, ror #35
  eor x9, x9, x17, ror #12
  eor x25, x25, x9, ror #37
  eor x4, x4, x29, ror #44
  usra v15.4s, v24.4s, #12
  bic x27, x29, x17, ror #41
  ldr x29, [x19, #272]
  eor x27, x27, x5, ror #46
  eor x26, x26, x4, ror #28
  stp x27, x9, [x20, #136]
  ldr x17, [x19, #224]
  ldr x5, [x19, #320]
  eor x5, x16, x5, ror #58
  ldr x9, [x20, #144]
  mul v24.4s, v26.4s, v3.s[2]
  ldur q0, [x7, #-16]
  tbl v19.16b, {v19.16b}, v1.16b
  ldr q29, [x8, #144]
  sqrdmulh v31.4s, v26.4s, v3.s[3]
  ushl v14.4s, v19.4s, v2.4s
  add v17.4s, v9.4s, v12.4s
  sqrdmulh v13.4s, v15.4s, v3.s[3]
  usra v11.4s, v14.4s, #12
  str x4, [x20, #152]
  eor x14, x14, x17, ror #50
  eor x4, x12, x28, ror #54
  add v6.4s, v18.4s, v22.4s
  eor x17, x15, x29, ror #36
  bic x15, x5, x17, ror #48
  eor x24, x24, x27, ror #8
  tbl v19.16b, {v8.16b}, v1.16b
  usra v28.4s, v23.4s, #12
  bic x16, x4, x5, ror #2
  ldr x12, [x20]
  ushl v9.4s, v19.4s, v2.4s
  eor x15, x15, x14, ror #41
  ldr x27, [x19, #376]
  eor x22, x22, x15, ror #25
  eor x16, x16, x17, ror #50
  sqrdmulh v23.4s, v28.4s, v3.s[3]
  stp x15, x16, [x20, #160]
  usra v29.4s, v9.4s, #12
  bic x29, x17, x14, ror #57
  eor x17, x13, x27, ror #23
  eor x28, x29, x17, ror #53
  mul v16.4s, v15.4s, v3.s[2]
  bic x13, x17, x4, ror #25
  mls v16.4s, v13.4s, v3.s[0]
  ushl v12.4s, v25.4s, v2.4s
  shl v15.4s, v23.4s, #13
  eor x27, x13, x5, ror #27
  sqrdmulh v10.4s, v29.4s, v3.s[3]
  tbl v25.16b, {v0.16b}, v1.16b
  bic x15, x14, x17, ror #60
  eor x13, x15, x4, ror #21
  str x28, [x20, #192]
  ldur q20, [x7, #24]
  eor x23, x23, x16, ror #23
  shl v13.4s, v31.4s, #13
  sub v14.4s, v24.4s, v31.4s
  ldr q22, [x8, #144]
  usra v22.4s, v12.4s, #12
  eor x26, x26, x28, ror #9
  shl v0.4s, v13.4s, #10
  eor x24, x24, x27, ror #62
  add v8.4s, v14.4s, v13.4s
  sub v8.4s, v8.4s, v0.4s
  mul v19.4s, v28.4s, v3.s[2]
  mul v9.4s, v29.4s, v3.s[2]
  tbl v20.16b, {v20.16b}, v1.16b
  eor x5, x22, x24, ror #63
  sub v29.4s, v22.4s, v8.4s
  eor x15, x26, x23, ror #63
  eor x17, x15, x12
  ldr x16, [x20, #96]
  eor x25, x25, x13, ror #2
  ushl v12.4s, v25.4s, v2.4s
  eor x4, x23, x25, ror #63
  eor x16, x4, x16, ror #46
  ushl v20.4s, v20.4s, v2.4s
  ldr x29, [x20, #48]
  add v8.4s, v22.4s, v8.4s
  stp x27, x13, [x20, #176]
  eor x12, x5, x29, ror #19
  eor x14, x25, x22, ror #63
  eor x13, x24, x26, ror #63
  ldr q26, [x8, #16]
  bic x29, x16, x12, ror #63
  eor x29, x17, x29, ror #21
  ldr x28, [x20, #192]
  eor x28, x14, x28, ror #9
  ldr x27, [x21, #8]
  mls v9.4s, v10.4s, v3.s[0]
  add v31.4s, v11.4s, v16.4s
  eor x9, x13, x9, ror #37
  sub v28.4s, v11.4s, v16.4s
  sqrdmulh v25.4s, v8.4s, v26.s[1]
  eor x29, x29, x27
  bic x27, x9, x16, ror #42
  eor x27, x27, x12, ror #41
  stp x29, x27, [x19, #208]
  ldr q10, [x8, #144]
  shl v11.4s, v15.4s, #10
  bic x12, x12, x17, ror #44
  bic x17, x17, x28, ror #50
  usra v10.4s, v20.4s, #12
  mul v18.4s, v31.4s, v26.s[0]
  sub v14.4s, v10.4s, v9.4s
  sqrdmulh v0.4s, v31.4s, v26.s[1]
  mov x22, x29
  mul v22.4s, v8.4s, v26.s[0]
  ror x23, x27, #43
  bic x29, x28, x9, ror #57
  eor x9, x17, x9, ror #43
  eor x27, x12, x28, ror #30
  ldr x28, [x20, #72]
  ldr x12, [x20, #128]
  mov x25, x9
  eor x29, x29, x16, ror #35
  eor x16, x5, x12, ror #49
  ldr x17, [x20, #80]
  eor x17, x15, x17, ror #39
  sub v20.4s, v19.4s, v23.4s
  add v23.4s, v20.4s, v15.4s
  ldr q8, [x8, #144]
  usra v8.4s, v12.4s, #12
  stp x29, x9, [x19, #224]
  eor x9, x14, x28, ror #44
  ldr x28, [x20, #24]
  str x27, [x19, #240]
  add v31.4s, v10.4s, v9.4s
  sqrdmulh v19.4s, v31.4s, v26.s[1]
  shl v13.4s, v19.4s, #13
  shl v15.4s, v0.4s, #13
  ror x24, x29, #50
  bic x29, x17, x9, ror #47
  sub v12.4s, v23.4s, v11.4s
  sub v20.4s, v8.4s, v12.4s
  shl v23.4s, v15.4s, #10
  add v9.4s, v8.4s, v12.4s
  mul v11.4s, v9.4s, v26.s[0]
  mul v16.4s, v29.4s, v26.s[2]
  eor x12, x13, x28
  eor x28, x29, x12, ror #39
  bic x29, x16, x17, ror #42
  eor x22, x22, x28, ror #61
  ror x26, x27, #20
  eor x27, x29, x9, ror #25
  stp x28, x27, [x19, #248]
  sqrdmulh v9.4s, v9.4s, v26.s[1]
  eor x23, x23, x27, ror #19
  bic x28, x9, x12, ror #56
  ldr x29, [x20, #176]
  eor x29, x4, x29, ror #62
  mul v24.4s, v31.4s, v26.s[0]
  bic x9, x12, x29, ror #31
  sub v18.4s, v18.4s, v0.4s
  sub v24.4s, v24.4s, v19.4s
  eor x9, x9, x16, ror #47
  shl v10.4s, v9.4s, #13
  bic x16, x29, x16, ror #16
  ldr x12, [x20, #104]
  mls v22.4s, v25.4s, v3.s[0]
  eor x17, x16, x17, ror #58
  eor x29, x28, x29, ror #23
  stp x17, x9, [x19, #264]
  ldr x16, [x20, #8]
  ldr x27, [x20, #160]
  str x29, [x19, #280]
  add v8.4s, v18.4s, v15.4s
  eor x28, x15, x27, ror #25
  sqrdmulh v15.4s, v29.4s, v26.s[3]
  sub v12.4s, v8.4s, v23.4s
  eor x25, x25, x9, ror #36
  eor x24, x24, x17, ror #3
  ldr x17, [x20, #152]
  sub v11.4s, v11.4s, v9.4s
  add v18.4s, v11.4s, v10.4s
  mul v0.4s, v20.4s, v26.s[2]
  eor x26, x26, x29, ror #44
  mul v31.4s, v14.4s, v26.s[2]
  ldr x27, [x20, #56]
  shl v19.4s, v10.4s, #10
  sub v18.4s, v18.4s, v19.4s
  sqrdmulh v29.4s, v20.4s, v26.s[3]
  add v19.4s, v30.4s, v22.4s
  eor x9, x5, x16, ror #43
  eor x16, x4, x27, ror #3
  eor x12, x13, x12, ror #63
  bic x27, x12, x16, ror #19
  eor x29, x27, x9, ror #24
  add v23.4s, v4.4s, v12.4s
  eor x22, x22, x29, ror #39
  shl v9.4s, v13.4s, #10
  eor x17, x14, x17, ror #28
  bic x27, x17, x12, ror #47
  add v8.4s, v24.4s, v13.4s
  sub v9.4s, v8.4s, v9.4s
  sub v12.4s, v4.4s, v12.4s
  sub v22.4s, v30.4s, v22.4s
  eor x27, x27, x16, ror #2
  bic x16, x16, x9, ror #5
  sqrdmulh v24.4s, v14.4s, v26.s[3]
  add v14.4s, v6.4s, v9.4s
  sqrdmulh v10.4s, v28.4s, v26.s[3]
  eor x23, x23, x27, ror #56
  stp x29, x27, [x19, #288]
  bic x27, x9, x28, ror #47
  mul v26.4s, v28.4s, v26.s[2]
  bic x9, x28, x17, ror #10
  eor x29, x9, x12, ror #57
  ldr x9, [x20, #40]
  sub v20.4s, v6.4s, v9.4s
  eor x17, x27, x17, ror #57
  ldr x27, [x20, #32]
  mls v0.4s, v29.4s, v3.s[0]
  sub v9.4s, v16.4s, v15.4s
  sub v30.4s, v31.4s, v24.4s
  eor x12, x16, x28, ror #52
  ldr x16, [x20, #184]
  shl v16.4s, v24.4s, #13
  eor x24, x24, x29, ror #46
  ldr q6, [x8, #32]
  shl v25.4s, v15.4s, #13
  str x12, [x19, #320]
  ldr x28, [x20, #88]
  sub v28.4s, v17.4s, v18.4s
  shl v24.4s, v16.4s, #10
  sub v29.4s, v21.4s, v0.4s
  stp x29, x17, [x19, #304]
  eor x25, x25, x17, ror #63
  eor x29, x13, x16, ror #2
  sqrdmulh v11.4s, v28.4s, v6.s[3]
  mul v13.4s, v14.4s, v6.s[0]
  eor x17, x15, x9, ror #61
  eor x9, x14, x27, ror #20
  add v8.4s, v9.4s, v25.4s
  mls v26.4s, v10.4s, v3.s[0]
  sqrdmulh v4.4s, v14.4s, v6.s[1]
  add v16.4s, v30.4s, v16.4s
  eor x26, x26, x12, ror #58
  ldr x12, [x20, #136]
  eor x12, x4, x12, ror #8
  sub v16.4s, v16.4s, v24.4s
  add v14.4s, v21.4s, v0.4s
  eor x16, x5, x28, ror #56
  bic x27, x12, x16, ror #5
  bic x28, x16, x17, ror #38
  shl v25.4s, v25.4s, #10
  eor x28, x28, x9, ror #47
  eor x22, x22, x28, ror #54
  eor x27, x27, x17, ror #43
  bic x17, x17, x9, ror #9
  eor x23, x23, x27, ror #49
  add v18.4s, v17.4s, v18.4s
  sub v31.4s, v7.4s, v16.4s
  stp x28, x27, [x19, #328]
  ldr x27, [x20, #64]
  eor x27, x13, x27, ror #36
  add v17.4s, v7.4s, v16.4s
  bic x28, x29, x12, ror #41
  eor x17, x17, x29, ror #44
  sqrdmulh v10.4s, v18.4s, v6.s[1]
  bic x9, x9, x29, ror #35
  ldr x13, [x20, #16]
  eor x12, x9, x12, ror #12
  eor x9, x4, x13, ror #50
  mul v30.4s, v20.4s, v6.s[2]
  ldr x29, [x20, #120]
  mul v18.4s, v18.4s, v6.s[0]
  eor x28, x28, x16, ror #46
  sub v18.4s, v18.4s, v10.4s
  sqrdmulh v21.4s, v20.4s, v6.s[3]
  ldr x16, [x20, #112]
  eor x15, x15, x29, ror #54
  mul v7.4s, v28.4s, v6.s[2]
  mls v30.4s, v21.4s, v3.s[0]
  eor x4, x14, x16, ror #58
  bic x13, x4, x27, ror #48
  ldr x14, [x20, #168]
  eor x16, x5, x14, ror #23
  eor x26, x26, x17, ror #28
  eor x13, x13, x9, ror #41
  eor x22, x22, x13, ror #25
  sub v25.4s, v8.4s, v25.4s
  bic x29, x15, x4, ror #2
  eor x29, x29, x27, ror #50
  eor x23, x23, x29, ror #23
  bic x14, x9, x16, ror #60
  eor x25, x25, x12, ror #37
  bic x9, x27, x9, ror #57
  eor x27, x14, x15, ror #21
  ldr q16, [x8, #48]
  sqrdmulh v8.4s, v14.4s, v16.s[1]
  stp x13, x29, [x19, #368]
  shl v24.4s, v10.4s, #13
  sub v20.4s, v5.4s, v26.4s
  add v10.4s, v18.4s, v24.4s
  sqrdmulh v28.4s, v17.4s, v16.s[1]
  mls v13.4s, v4.4s, v3.s[0]
  sub v18.4s, v19.4s, v13.4s
  shl v15.4s, v28.4s, #13
  bic x5, x16, x15, ror #25
  ldr x13, [x19, #256]
  eor x24, x24, x28, ror #8
  add v6.4s, v19.4s, v13.4s
  shl v9.4s, v24.4s, #10
  sub v24.4s, v27.4s, v25.4s
  stp x28, x12, [x19, #344]
  ldr x28, [x21, #16]
  eor x4, x5, x4, ror #27
  ldr x12, [x19, #208]
  sub v0.4s, v7.4s, v11.4s
  eor x14, x9, x16, ror #53
  add v21.4s, v5.4s, v26.4s
  stp x4, x27, [x19, #384]
  ldr x29, [x19, #352]
  str x14, [x19, #400]
  shl v11.4s, v11.4s, #13
  add v7.4s, v27.4s, v25.4s
  eor x9, x26, x14, ror #9
  mul v13.4s, v17.4s, v16.s[0]
  sub v17.4s, v13.4s, v28.4s
  eor x24, x24, x4, ror #62
  eor x4, x22, x24, ror #63
  eor x14, x24, x9, ror #63
  eor x15, x9, x23, ror #63
  mul v5.4s, v14.4s, v16.s[0]
  sqrdmulh v26.4s, v31.4s, v16.s[3]
  add v19.4s, v17.4s, v15.4s
  add v0.4s, v0.4s, v11.4s
  str x17, [x19, #360]
  eor x25, x25, x27, ror #2
  eor x17, x23, x25, ror #63
  eor x5, x25, x22, ror #63
  sub v4.4s, v10.4s, v9.4s
  add v28.4s, v23.4s, v4.4s
  eor x13, x4, x13, ror #19
  eor x9, x14, x29, ror #37
  ldr x16, [x19, #304]
  eor x16, x17, x16, ror #46
  bic x29, x16, x13, ror #63
  bic x27, x9, x16, ror #42
  eor x27, x27, x13, ror #41
  eor x12, x15, x12
  mul v17.4s, v31.4s, v16.s[2]
  eor x29, x12, x29, ror #21
  eor x28, x29, x28
  mov x22, x28
  sub v14.4s, v23.4s, v4.4s
  add v23.4s, v22.4s, v30.4s
  stp x28, x27, [x20]
  ldr x29, [x19, #400]
  eor x28, x5, x29, ror #9
  sqrdmulh v13.4s, v29.4s, v16.s[3]
  ror x23, x27, #43
  sub v22.4s, v22.4s, v30.4s
  bic x27, x12, x28, ror #50
  eor x27, x27, x9, ror #43
  bic x29, x28, x9, ror #57
  ldr x9, [x19, #288]
  shl v11.4s, v11.4s, #10
  sub v10.4s, v0.4s, v11.4s
  eor x16, x29, x16, ror #35
  stp x16, x27, [x20, #16]
  sub v17.4s, v17.4s, v26.4s
  ldr q4, [x8, #64]
  sqrdmulh v9.4s, v18.4s, v4.s[3]
  shl v30.4s, v8.4s, #13
  add v27.4s, v12.4s, v10.4s
  mov x25, x27
  ldr x27, [x19, #232]
  mul v18.4s, v18.4s, v4.s[2]
  shl v25.4s, v26.4s, #13
  mul v16.4s, v29.4s, v16.s[2]
  add v29.4s, v17.4s, v25.4s
  mls v16.4s, v13.4s, v3.s[0]
  bic x29, x13, x12, ror #44
  eor x29, x29, x28, ror #30
  sub v8.4s, v5.4s, v8.4s
  ldr x28, [x19, #280]
  eor x12, x14, x27
  shl v31.4s, v15.4s, #10
  str x29, [x20, #32]
  sub v19.4s, v19.4s, v31.4s
  shl v5.4s, v25.4s, #10
  ldr x27, [x19, #336]
  ror x26, x29, #20
  eor x13, x15, x9, ror #39
  ldr x29, [x19, #384]
  shl v0.4s, v30.4s, #10
  mul v13.4s, v6.4s, v4.s[0]
  ror x24, x16, #50
  add v8.4s, v8.4s, v30.4s
  sub v0.4s, v8.4s, v0.4s
  eor x29, x17, x29, ror #62
  eor x16, x4, x27, ror #49
  add v11.4s, v7.4s, v19.4s
  eor x9, x5, x28, ror #44
  bic x28, x13, x9, ror #47
  ldr q17, [x8, #80]
  bic x27, x16, x13, ror #42
  eor x28, x28, x12, ror #39
  eor x27, x27, x9, ror #25
  bic x9, x9, x12, ror #56
  stp x28, x27, [x20, #40]
  eor x23, x23, x27, ror #19
  bic x27, x29, x16, ror #16
  eor x22, x22, x28, ror #61
  ldr x28, [x19, #368]
  sub v26.4s, v29.4s, v5.4s
  add x7, x7, #10
  eor x27, x27, x13, ror #58
  bic x12, x12, x29, ror #31
  eor x13, x9, x29, ror #23
  sqrdmulh v8.4s, v6.4s, v4.s[1]
  mls v13.4s, v8.4s, v3.s[0]
  sub v31.4s, v24.4s, v26.4s
  add v30.4s, v24.4s, v26.4s
  sub v24.4s, v20.4s, v16.4s
  eor x24, x24, x27, ror #3
  eor x29, x12, x16, ror #47
  sub v29.4s, v12.4s, v10.4s
  ldr q12, [x8, #96]
  sqrdmulh v15.4s, v23.4s, v17.s[1]
  sub v5.4s, v7.4s, v19.4s
  ldr x9, [x19, #216]
  str x13, [x20, #72]
  eor x9, x4, x9, ror #43
  sub v4.4s, v28.4s, v13.4s
  mul v19.4s, v23.4s, v17.s[0]
  eor x25, x25, x29, ror #36
  ldr x12, [x19, #312]
  stp x27, x29, [x20, #56]
  shl v26.4s, v15.4s, #13
  mul v23.4s, v11.4s, v12.s[0]
  eor x12, x14, x12, ror #63
  ldr x16, [x19, #264]
  eor x16, x17, x16, ror #3
  mul v8.4s, v22.4s, v17.s[2]
  ldr x27, [x19, #360]
  sqrdmulh v6.4s, v22.4s, v17.s[3]
  eor x28, x15, x28, ror #25
  eor x26, x26, x13, ror #44
  eor x13, x5, x27, ror #28
  bic x27, x13, x12, ror #47
  bic x29, x12, x16, ror #19
  eor x29, x29, x9, ror #24
  shl v10.4s, v9.4s, #13
  sub v7.4s, v18.4s, v9.4s
  sqrdmulh v11.4s, v11.4s, v12.s[1]
  eor x27, x27, x16, ror #2
  eor x23, x23, x27, ror #56
  stp x29, x27, [x20, #80]
  shl v9.4s, v10.4s, #10
  bic x27, x28, x13, ror #10
  bic x16, x16, x9, ror #5
  eor x16, x16, x28, ror #52
  eor x22, x22, x29, ror #39
  sub v22.4s, v19.4s, v15.4s
  eor x29, x27, x12, ror #57
  eor x24, x24, x29, ror #46
  str x16, [x20, #112]
  bic x9, x9, x28, ror #47
  eor x27, x9, x13, ror #57
  ldr x28, [x19, #296]
  ldr x12, [x19, #344]
  add v7.4s, v7.4s, v10.4s
  add v25.4s, v21.4s, v0.4s
  ldr x13, [x19, #248]
  eor x13, x15, x13, ror #61
  add v10.4s, v28.4s, v13.4s
  shl v15.4s, v26.4s, #10
  sqrdmulh v28.4s, v5.4s, v12.s[3]
  ldr x9, [x19, #240]
  sub v18.4s, v7.4s, v9.4s
  add v19.4s, v20.4s, v16.4s
  sub v13.4s, v21.4s, v0.4s
  eor x9, x5, x9, ror #20
  sub v20.4s, v23.4s, v11.4s
  stp x29, x27, [x20, #96]
  ldr x29, [x19, #392]
  add v22.4s, v22.4s, v26.4s
  eor x12, x17, x12, ror #8
  eor x29, x14, x29, ror #2
  add v9.4s, v14.4s, v18.4s
  sub v22.4s, v22.4s, v15.4s
  mls v8.4s, v6.4s, v3.s[0]
  sub v26.4s, v14.4s, v18.4s
  sub v23.4s, v29.4s, v8.4s
  eor x26, x26, x16, ror #58
  eor x16, x4, x28, ror #56
  ldr q16, [x8, #112]
  sqrdmulh v7.4s, v30.4s, v16.s[1]
  bic x28, x16, x13, ror #38
  eor x28, x28, x9, ror #47
  add v14.4s, v27.4s, v22.4s
  eor x25, x25, x27, ror #63
  bic x27, x12, x16, ror #5
  eor x27, x27, x13, ror #43
  bic x13, x13, x9, ror #9
  eor x22, x22, x28, ror #54
  add x11, x11, #10
  stp q9, q26, [x6, #32]
  stp x28, x27, [x20, #120]
  eor x23, x23, x27, ror #49
  bic x27, x9, x29, ror #35
  sqrdmulh v15.4s, v31.4s, v16.s[3]
  sub v27.4s, v27.4s, v22.4s
  bic x28, x29, x12, ror #41
  eor x9, x28, x16, ror #46
  shl v18.4s, v7.4s, #13
  mul v0.4s, v5.4s, v12.s[2]
  shl v12.4s, v18.4s, #10
  eor x16, x13, x29, ror #44
  str x16, [x20, #152]
  ldr x29, [x19, #224]
  eor x12, x27, x12, ror #12
  shl v22.4s, v11.4s, #13
  stp q14, q27, [x6, #64]
  shl v9.4s, v22.4s, #10
  ldr x13, [x19, #272]
  ldr x28, [x19, #320]
  eor x5, x5, x28, ror #58
  mls v0.4s, v28.4s, v3.s[0]
  add v27.4s, v13.4s, v0.4s
  eor x28, x14, x13, ror #36
  ldr x14, [x19, #328]
  eor x14, x15, x14, ror #54
  add v8.4s, v29.4s, v8.4s
  ldr x27, [x19, #376]
  eor x4, x4, x27, ror #23
  mul v14.4s, v31.4s, v16.s[2]
  shl v31.4s, v15.4s, #13
  sub v6.4s, v14.4s, v15.4s
  sub v21.4s, v13.4s, v0.4s
  mul v30.4s, v30.4s, v16.s[0]
  shl v26.4s, v31.4s, #10
  stp q8, q23, [x6, #96]
  bic x13, x5, x28, ror #48
  bic x27, x14, x5, ror #2
  eor x25, x25, x12, ror #37
  stp x9, x12, [x20, #136]
  add x12, x19, #208
  add v28.4s, v20.4s, v22.4s
  sub v16.4s, v28.4s, v9.4s
  eor x27, x27, x28, ror #50
  eor x23, x23, x27, ror #23
  stp q27, q21, [x6, #160]
  eor x29, x17, x29, ror #50
  sub v0.4s, v25.4s, v16.4s
  sub v20.4s, v30.4s, v7.4s
  bic x15, x28, x29, ror #57
  sub x19, x20, #208
  eor x15, x15, x4, ror #53
  bic x17, x4, x14, ror #25
  add v15.4s, v6.4s, v31.4s
  sub v31.4s, v15.4s, v26.4s
  sub v27.4s, v24.4s, v31.4s
  eor x13, x13, x29, ror #41
  bic x4, x29, x4, ror #60
  eor x29, x17, x5, ror #27
  str x15, [x20, #192]
  add v23.4s, v24.4s, v31.4s
  stp q23, q27, [x6, #224]
  eor x5, x24, x9, ror #8
  eor x24, x5, x29, ror #62
  add v21.4s, v20.4s, v18.4s
  sub v17.4s, v21.4s, v12.4s
  sub v26.4s, v19.4s, v17.4s
  add v15.4s, v19.4s, v17.4s
  stp q15, q26, [x6, #192]
  eor x4, x4, x14, ror #21
  eor x25, x25, x4, ror #2
  add v24.4s, v25.4s, v16.4s
  eor x22, x22, x13, ror #25
  stp q24, q0, [x6, #128]
  stp x13, x27, [x20, #160]
  eor x14, x26, x16, ror #28
  stp q10, q4, [x6]
  stp x29, x4, [x20, #176]
  mov x20, x12
  eor x26, x14, x15, ror #9
  add x21, x21, #24
  add x6, x6, #256
  subs x10, x10, #1
  b.ne Lfastpq_dsa_mask_head19_with_neon_loop1
  ret
FASTP_END fastpq_dsa_mask_head19_with_neon

FASTP_TEXT fastpq_dsa_z_ntt44_neon
/* As for a mask, with the check of the norm. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_z_ntt44_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  movi v0.2d, #0
  FASTP_ADR x16, Ldsa_neon_fields18
  ldr q18, [x16, #32]
  movz w12, #65458
  ldp q16, q23, [x16]
  movk w12, #1, lsl #16
  FASTP_ADR x6, Ldsa_neon_head
  dup v31.4s, w12
  add x7, x2, #1024
  movz x8, #16
  .p2align 4
Lfastpq_dsa_z_ntt44_neon_loop1:
  ldur q3, [x1, #20]
  ldr q17, [x1]
  ldur q14, [x1, #9]
  ldur q12, [x1, #18]
  add x1, x1, #36
  tbl v29.16b, {v17.16b}, v16.16b
  ldr q10, [x6, #128]
  tbl v8.16b, {v3.16b}, v23.16b
  ushl v25.4s, v29.4s, v18.4s
  ldr q11, [x6, #128]
  ushl v30.4s, v8.4s, v18.4s
  usra v10.4s, v30.4s, #14
  tbl v2.16b, {v12.16b}, v16.16b
  tbl v22.16b, {v14.16b}, v16.16b
  ushl v6.4s, v22.4s, v18.4s
  ldr q1, [x6, #128]
  usra v1.4s, v6.4s, #14
  abs v21.4s, v1.4s
  usra v11.4s, v25.4s, #14
  cmge v15.4s, v21.4s, v31.4s
  ldr q19, [x6, #128]
  ushl v21.4s, v2.4s, v18.4s
  usra v19.4s, v21.4s, #14
  abs v4.4s, v19.4s
  stp q11, q1, [x7], #32
  stp q19, q10, [x7], #32
  abs v21.4s, v11.4s
  cmge v1.4s, v21.4s, v31.4s
  orr v13.16b, v0.16b, v1.16b
  abs v28.4s, v10.4s
  cmge v26.4s, v28.4s, v31.4s
  orr v15.16b, v13.16b, v15.16b
  cmge v11.4s, v4.4s, v31.4s
  orr v13.16b, v15.16b, v11.16b
  orr v0.16b, v13.16b, v26.16b
  subs x8, x8, #1
  b.ne Lfastpq_dsa_z_ntt44_neon_loop1
  ext v31.16b, v0.16b, v0.16b, #8
  mov x6, x2
  orr v16.16b, v0.16b, v31.16b
  cmtst v23.2d, v16.2d, v16.2d
  ushr v18.2d, v23.2d, #63
  umov x3, v18.d[0]
  add x7, x2, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x2
  bl fastpq_dsa_forward_tail_neon
  mov x0, x3
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_z_ntt44_neon

FASTP_TEXT fastpq_dsa_key_row44_neon
/* A row of t, rounded and packed. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_key_row44_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x6, x5
  mov x7, x2
  mov x8, x3
  add x9, x2, #3072
  add x10, x3, #3072
  bl fastpq_dsa_products4_neon
  add x6, x5, #1024
  add x7, x5, #0
  bl fastpq_dsa_row_head_neon
  add x6, x5, #0
  add x7, x5, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x1
  mov x8, x4
  mov x9, x5
  bl fastpq_dsa_key_end_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_key_row44_neon

FASTP_TEXT fastpq_dsa_verify_row44_neon
/* A row of w, with c t1 as its last term. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_verify_row44_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  ldr x9, [x4, #1024]
  mov x6, x5
  mov x7, x1
  mov x8, x2
  mov x10, x4
  add x3, x3, x9
  mov x9, x3
  bl fastpq_dsa_products5_neon
  add x6, x5, #1024
  add x7, x5, #0
  bl fastpq_dsa_row_head_neon
  add x6, x5, #0
  add x7, x5, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x5
  bl fastpq_dsa_verify_end44_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_verify_row44_neon

FASTP_TEXT fastpq_dsa_commit_row44_neon
/* A row of w, its high part packed and its low part kept. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_commit_row44_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x6, x4
  mov x7, x2
  mov x8, x3
  add x9, x2, #3072
  add x10, x3, #3072
  bl fastpq_dsa_products4_neon
  add x6, x4, #1024
  add x7, x4, #0
  bl fastpq_dsa_row_head_neon
  add x6, x4, #0
  add x7, x4, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x1
  add x8, x4, #0
  bl fastpq_dsa_commit_end44_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_commit_row44_neon

FASTP_TEXT fastpq_dsa_commit_row44_with_neon
/* A row of w, its high part packed and its low part kept. With a job. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_commit_row44_with_neon
  sub sp, sp, #160
  .cfi_def_cfa 31, 160
  stp x19, x20, [sp, #0]
  stp x21, x22, [sp, #16]
  stp x23, x24, [sp, #32]
  stp x25, x26, [sp, #48]
  stp x27, x28, [sp, #64]
  stp x29, x30, [sp, #80]
  stp d8, d9, [sp, #96]
  stp d10, d11, [sp, #112]
  stp d12, d13, [sp, #128]
  stp d14, d15, [sp, #144]
  .cfi_offset 19, -160
  .cfi_offset 20, -152
  .cfi_offset 21, -144
  .cfi_offset 22, -136
  .cfi_offset 23, -128
  .cfi_offset 24, -120
  .cfi_offset 25, -112
  .cfi_offset 26, -104
  .cfi_offset 27, -96
  .cfi_offset 28, -88
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x27, x7
  mov x8, x4
  mov x7, x5
  bl fastpq_dsa_job_begin_neon
  mov x6, x4
  mov x7, x2
  mov x8, x3
  add x9, x2, #3072
  add x10, x3, #3072
  bl fastpq_dsa_products4_neon
  mov x2, x5
  mov x3, x27
  sub x6, x19, #2656
  sub x7, x19, #3680
  bl fastpq_dsa_row_head_with_neon
  sub x6, x19, #3680
  sub x7, x19, #2656
  bl fastpq_dsa_row_tail_with_neon
  mov x6, x2
  mov x7, x3
  bl fastpq_dsa_job_end_neon
  mov x6, x0
  mov x7, x1
  sub x8, x19, #3680
  bl fastpq_dsa_commit_end44_neon
  ldp x19, x20, [sp, #0]
  ldp x21, x22, [sp, #16]
  ldp x23, x24, [sp, #32]
  ldp x25, x26, [sp, #48]
  ldp x27, x28, [sp, #64]
  ldp x29, x30, [sp, #80]
  ldp d8, d9, [sp, #96]
  ldp d10, d11, [sp, #112]
  ldp d12, d13, [sp, #128]
  ldp d14, d15, [sp, #144]
  add sp, sp, #160
  .cfi_def_cfa 31, 0
  .cfi_restore 19
  .cfi_restore 20
  .cfi_restore 21
  .cfi_restore 22
  .cfi_restore 23
  .cfi_restore 24
  .cfi_restore 25
  .cfi_restore 26
  .cfi_restore 27
  .cfi_restore 28
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_commit_row44_with_neon

FASTP_TEXT fastpq_dsa_verify_c44_neon
/* The negated NTT of c, followed by the address of the first tail. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_verify_c44_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  str x2, [x0, #1024]
  movi v0.2d, #0
  add x1, x3, #1024
  movz x5, #16
  .p2align 4
Lfastpq_dsa_verify_c44_neon_loop1:
  ldr q1, [x4], #16
  ssubl v2.8h, v0.8b, v1.8b
  ssubl2 v1.8h, v0.16b, v1.16b
  sxtl v3.4s, v2.4h
  sxtl2 v2.4s, v2.8h
  stp q3, q2, [x1], #32
  sxtl v2.4s, v1.4h
  sxtl2 v3.4s, v1.8h
  stp q2, q3, [x1], #32
  subs x5, x5, #1
  b.ne Lfastpq_dsa_verify_c44_neon_loop1
  mov x6, x3
  add x7, x3, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x3
  bl fastpq_dsa_forward_tail_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_verify_c44_neon

FASTP_TEXT fastpq_dsa_z_ntt65_neon
/* As for a mask, with the check of the norm. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_z_ntt65_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  FASTP_ADR x15, Ldsa_neon_fields20
  FASTP_ADR x5, Ldsa_neon_head
  movz w7, #65340
  movk w7, #7, lsl #16
  dup v1.4s, w7
  ldp q2, q3, [x15]
  movi v0.2d, #0
  ldr q4, [x15, #32]
  add x6, x2, #1024
  movz x7, #16
  .p2align 4
Lfastpq_dsa_z_ntt65_neon_loop1:
  ldr q10, [x1]
  ldur q21, [x1, #24]
  ldur q14, [x1, #10]
  ldur q5, [x1, #20]
  tbl v19.16b, {v10.16b}, v2.16b
  ldr q25, [x5, #144]
  tbl v9.16b, {v5.16b}, v2.16b
  ushl v8.4s, v19.4s, v4.4s
  ldr q13, [x5, #144]
  usra v13.4s, v8.4s, #12
  tbl v7.16b, {v21.16b}, v3.16b
  ushl v7.4s, v7.4s, v4.4s
  ushl v6.4s, v9.4s, v4.4s
  ldr q10, [x5, #144]
  ldr q5, [x5, #144]
  tbl v27.16b, {v14.16b}, v2.16b
  ushl v28.4s, v27.4s, v4.4s
  usra v25.4s, v6.4s, #12
  usra v5.4s, v28.4s, #12
  abs v17.4s, v13.4s
  cmge v16.4s, v17.4s, v1.4s
  usra v10.4s, v7.4s, #12
  abs v29.4s, v5.4s
  add x1, x1, #40
  abs v30.4s, v10.4s
  abs v15.4s, v25.4s
  cmge v27.4s, v30.4s, v1.4s
  stp q13, q5, [x6], #32
  orr v26.16b, v0.16b, v16.16b
  cmge v18.4s, v29.4s, v1.4s
  orr v31.16b, v26.16b, v18.16b
  stp q25, q10, [x6], #32
  cmge v23.4s, v15.4s, v1.4s
  orr v28.16b, v31.16b, v23.16b
  orr v0.16b, v28.16b, v27.16b
  subs x7, x7, #1
  b.ne Lfastpq_dsa_z_ntt65_neon_loop1
  ext v28.16b, v0.16b, v0.16b, #8
  orr v1.16b, v0.16b, v28.16b
  cmtst v13.2d, v1.2d, v1.2d
  add x7, x2, #1024
  mov x6, x2
  ushr v28.2d, v13.2d, #63
  umov x3, v28.d[0]
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x2
  bl fastpq_dsa_forward_tail_neon
  mov x0, x3
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_z_ntt65_neon

FASTP_TEXT fastpq_dsa_key_row65_neon
/* A row of t, rounded and packed. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_key_row65_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x6, x5
  add x9, x2, #1, lsl #12
  mov x7, x2
  mov x8, x3
  add x10, x3, #1, lsl #12
  bl fastpq_dsa_products5_neon
  add x6, x5, #1024
  add x7, x5, #0
  bl fastpq_dsa_row_head_neon
  add x6, x5, #0
  add x7, x5, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x1
  mov x8, x4
  mov x9, x5
  bl fastpq_dsa_key_end_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_key_row65_neon

FASTP_TEXT fastpq_dsa_verify_row65_neon
/* A row of w, with c t1 as its last term. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_verify_row65_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  ldr x9, [x4, #1024]
  mov x6, x5
  mov x7, x1
  mov x8, x2
  mov x10, x4
  add x3, x3, x9
  mov x9, x3
  bl fastpq_dsa_products6_neon
  add x6, x5, #1024
  add x7, x5, #0
  bl fastpq_dsa_row_head_neon
  add x6, x5, #0
  add x7, x5, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x5
  bl fastpq_dsa_verify_end16_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_verify_row65_neon

FASTP_TEXT fastpq_dsa_commit_row65_neon
/* A row of w, its high part packed and its low part kept. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_commit_row65_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x6, x4
  add x9, x2, #1, lsl #12
  mov x7, x2
  mov x8, x3
  add x10, x3, #1, lsl #12
  bl fastpq_dsa_products5_neon
  add x6, x4, #1024
  add x7, x4, #0
  bl fastpq_dsa_row_head_neon
  add x6, x4, #0
  add x7, x4, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x1
  add x8, x4, #0
  bl fastpq_dsa_commit_end16_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_commit_row65_neon

FASTP_TEXT fastpq_dsa_commit_row65_with_neon
/* A row of w, its high part packed and its low part kept. With a job. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_commit_row65_with_neon
  sub sp, sp, #160
  .cfi_def_cfa 31, 160
  stp x19, x20, [sp, #0]
  stp x21, x22, [sp, #16]
  stp x23, x24, [sp, #32]
  stp x25, x26, [sp, #48]
  stp x27, x28, [sp, #64]
  stp x29, x30, [sp, #80]
  stp d8, d9, [sp, #96]
  stp d10, d11, [sp, #112]
  stp d12, d13, [sp, #128]
  stp d14, d15, [sp, #144]
  .cfi_offset 19, -160
  .cfi_offset 20, -152
  .cfi_offset 21, -144
  .cfi_offset 22, -136
  .cfi_offset 23, -128
  .cfi_offset 24, -120
  .cfi_offset 25, -112
  .cfi_offset 26, -104
  .cfi_offset 27, -96
  .cfi_offset 28, -88
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x27, x7
  mov x8, x4
  mov x7, x5
  bl fastpq_dsa_job_begin_neon
  mov x6, x4
  add x9, x2, #1, lsl #12
  mov x7, x2
  mov x8, x3
  add x10, x3, #1, lsl #12
  bl fastpq_dsa_products5_neon
  mov x2, x5
  mov x3, x27
  sub x6, x19, #2656
  sub x7, x19, #3680
  bl fastpq_dsa_row_head_with_neon
  sub x6, x19, #3680
  sub x7, x19, #2656
  bl fastpq_dsa_row_tail_with_neon
  mov x6, x2
  mov x7, x3
  bl fastpq_dsa_job_end_neon
  mov x6, x0
  mov x7, x1
  sub x8, x19, #3680
  bl fastpq_dsa_commit_end16_neon
  ldp x19, x20, [sp, #0]
  ldp x21, x22, [sp, #16]
  ldp x23, x24, [sp, #32]
  ldp x25, x26, [sp, #48]
  ldp x27, x28, [sp, #64]
  ldp x29, x30, [sp, #80]
  ldp d8, d9, [sp, #96]
  ldp d10, d11, [sp, #112]
  ldp d12, d13, [sp, #128]
  ldp d14, d15, [sp, #144]
  add sp, sp, #160
  .cfi_def_cfa 31, 0
  .cfi_restore 19
  .cfi_restore 20
  .cfi_restore 21
  .cfi_restore 22
  .cfi_restore 23
  .cfi_restore 24
  .cfi_restore 25
  .cfi_restore 26
  .cfi_restore 27
  .cfi_restore 28
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_commit_row65_with_neon

FASTP_TEXT fastpq_dsa_verify_c65_neon
/* The negated NTT of c, followed by the address of the first tail. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_verify_c65_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  str x2, [x0, #1024]
  movi v0.2d, #0
  add x1, x3, #1024
  movz x5, #16
  .p2align 4
Lfastpq_dsa_verify_c65_neon_loop1:
  ldr q1, [x4], #16
  ssubl v2.8h, v0.8b, v1.8b
  ssubl2 v1.8h, v0.16b, v1.16b
  sxtl v3.4s, v2.4h
  sxtl2 v2.4s, v2.8h
  stp q3, q2, [x1], #32
  sxtl v2.4s, v1.4h
  sxtl2 v3.4s, v1.8h
  stp q2, q3, [x1], #32
  subs x5, x5, #1
  b.ne Lfastpq_dsa_verify_c65_neon_loop1
  mov x6, x3
  add x7, x3, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x3
  bl fastpq_dsa_forward_tail_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_verify_c65_neon

FASTP_TEXT fastpq_dsa_z_ntt87_neon
/* As for a mask, with the check of the norm. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_z_ntt87_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  movi v0.2d, #0
  FASTP_ADR x5, Ldsa_neon_head
  add x6, x2, #1024
  FASTP_ADR x7, Ldsa_neon_fields20
  ldp q2, q3, [x7]
  movz w8, #65416
  movk w8, #7, lsl #16
  dup v1.4s, w8
  movz x8, #16
  ldr q4, [x7, #32]
  .p2align 4
Lfastpq_dsa_z_ntt87_neon_loop1:
  ldr q29, [x1]
  ldur q25, [x1, #24]
  tbl v27.16b, {v25.16b}, v3.16b
  ldur q5, [x1, #10]
  ldur q6, [x1, #20]
  tbl v13.16b, {v29.16b}, v2.16b
  ushl v21.4s, v13.4s, v4.4s
  ldr q9, [x5, #144]
  tbl v28.16b, {v5.16b}, v2.16b
  ushl v7.4s, v27.4s, v4.4s
  ldr q10, [x5, #144]
  usra v9.4s, v21.4s, #12
  ldr q20, [x5, #144]
  usra v20.4s, v7.4s, #12
  abs v13.4s, v9.4s
  ldr q21, [x5, #144]
  tbl v5.16b, {v6.16b}, v2.16b
  cmge v11.4s, v13.4s, v1.4s
  ushl v18.4s, v28.4s, v4.4s
  ushl v19.4s, v5.4s, v4.4s
  usra v10.4s, v19.4s, #12
  abs v26.4s, v20.4s
  usra v21.4s, v18.4s, #12
  abs v23.4s, v21.4s
  add x1, x1, #40
  stp q9, q21, [x6], #32
  stp q10, q20, [x6], #32
  abs v28.4s, v10.4s
  orr v20.16b, v0.16b, v11.16b
  cmge v24.4s, v26.4s, v1.4s
  cmge v0.4s, v23.4s, v1.4s
  cmge v15.4s, v28.4s, v1.4s
  orr v0.16b, v20.16b, v0.16b
  orr v11.16b, v0.16b, v15.16b
  orr v0.16b, v11.16b, v24.16b
  subs x8, x8, #1
  b.ne Lfastpq_dsa_z_ntt87_neon_loop1
  ext v31.16b, v0.16b, v0.16b, #8
  mov x6, x2
  orr v16.16b, v0.16b, v31.16b
  cmtst v23.2d, v16.2d, v16.2d
  ushr v18.2d, v23.2d, #63
  umov x3, v18.d[0]
  add x7, x2, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x2
  bl fastpq_dsa_forward_tail_neon
  mov x0, x3
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_z_ntt87_neon

FASTP_TEXT fastpq_dsa_key_row87_neon
/* A row of t, rounded and packed. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_key_row87_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x6, x5
  add x9, x2, #1, lsl #12
  mov x7, x2
  mov x8, x3
  add x10, x3, #1, lsl #12
  add x9, x9, #2048
  add x10, x10, #2048
  bl fastpq_dsa_products7_neon
  add x6, x5, #1024
  add x7, x5, #0
  bl fastpq_dsa_row_head_neon
  add x6, x5, #0
  add x7, x5, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x1
  mov x8, x4
  mov x9, x5
  bl fastpq_dsa_key_end_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_key_row87_neon

FASTP_TEXT fastpq_dsa_verify_row87_neon
/* A row of w, with c t1 as its last term. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_verify_row87_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  ldr x9, [x4, #1024]
  mov x6, x5
  mov x7, x1
  mov x8, x2
  mov x10, x4
  add x3, x3, x9
  mov x9, x3
  bl fastpq_dsa_products8_neon
  add x6, x5, #1024
  add x7, x5, #0
  bl fastpq_dsa_row_head_neon
  add x6, x5, #0
  add x7, x5, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x5
  bl fastpq_dsa_verify_end16_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_verify_row87_neon

FASTP_TEXT fastpq_dsa_commit_row87_neon
/* A row of w, its high part packed and its low part kept. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_commit_row87_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x6, x4
  add x9, x2, #1, lsl #12
  mov x7, x2
  mov x8, x3
  add x10, x3, #1, lsl #12
  add x9, x9, #2048
  add x10, x10, #2048
  bl fastpq_dsa_products7_neon
  add x6, x4, #1024
  add x7, x4, #0
  bl fastpq_dsa_row_head_neon
  add x6, x4, #0
  add x7, x4, #1024
  bl fastpq_dsa_row_tail_neon
  mov x6, x0
  mov x7, x1
  add x8, x4, #0
  bl fastpq_dsa_commit_end16_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_commit_row87_neon

FASTP_TEXT fastpq_dsa_commit_row87_with_neon
/* A row of w, its high part packed and its low part kept. With a job. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_commit_row87_with_neon
  sub sp, sp, #160
  .cfi_def_cfa 31, 160
  stp x19, x20, [sp, #0]
  stp x21, x22, [sp, #16]
  stp x23, x24, [sp, #32]
  stp x25, x26, [sp, #48]
  stp x27, x28, [sp, #64]
  stp x29, x30, [sp, #80]
  stp d8, d9, [sp, #96]
  stp d10, d11, [sp, #112]
  stp d12, d13, [sp, #128]
  stp d14, d15, [sp, #144]
  .cfi_offset 19, -160
  .cfi_offset 20, -152
  .cfi_offset 21, -144
  .cfi_offset 22, -136
  .cfi_offset 23, -128
  .cfi_offset 24, -120
  .cfi_offset 25, -112
  .cfi_offset 26, -104
  .cfi_offset 27, -96
  .cfi_offset 28, -88
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  mov x27, x7
  mov x8, x4
  mov x7, x5
  bl fastpq_dsa_job_begin_neon
  mov x6, x4
  add x9, x2, #1, lsl #12
  mov x7, x2
  mov x8, x3
  add x10, x3, #1, lsl #12
  add x9, x9, #2048
  add x10, x10, #2048
  bl fastpq_dsa_products7_neon
  mov x2, x5
  mov x3, x27
  sub x6, x19, #2656
  sub x7, x19, #3680
  bl fastpq_dsa_row_head_with_neon
  sub x6, x19, #3680
  sub x7, x19, #2656
  bl fastpq_dsa_row_tail_with_neon
  mov x6, x2
  mov x7, x3
  bl fastpq_dsa_job_end_neon
  mov x6, x0
  mov x7, x1
  sub x8, x19, #3680
  bl fastpq_dsa_commit_end16_neon
  ldp x19, x20, [sp, #0]
  ldp x21, x22, [sp, #16]
  ldp x23, x24, [sp, #32]
  ldp x25, x26, [sp, #48]
  ldp x27, x28, [sp, #64]
  ldp x29, x30, [sp, #80]
  ldp d8, d9, [sp, #96]
  ldp d10, d11, [sp, #112]
  ldp d12, d13, [sp, #128]
  ldp d14, d15, [sp, #144]
  add sp, sp, #160
  .cfi_def_cfa 31, 0
  .cfi_restore 19
  .cfi_restore 20
  .cfi_restore 21
  .cfi_restore 22
  .cfi_restore 23
  .cfi_restore 24
  .cfi_restore 25
  .cfi_restore 26
  .cfi_restore 27
  .cfi_restore 28
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_commit_row87_with_neon

FASTP_TEXT fastpq_dsa_verify_c87_neon
/* The negated NTT of c, followed by the address of the first tail. For public data. */
  .p2align 6
FASTP_LOCAL fastpq_dsa_verify_c87_neon
  sub sp, sp, #80
  .cfi_def_cfa 31, 80
  stp x29, x30, [sp, #0]
  stp d8, d9, [sp, #16]
  stp d10, d11, [sp, #32]
  stp d12, d13, [sp, #48]
  stp d14, d15, [sp, #64]
  .cfi_offset 29, -80
  .cfi_offset 30, -72
  .cfi_offset 72, -64
  .cfi_offset 73, -56
  .cfi_offset 74, -48
  .cfi_offset 75, -40
  .cfi_offset 76, -32
  .cfi_offset 77, -24
  .cfi_offset 78, -16
  .cfi_offset 79, -8
  str x2, [x0, #1024]
  movi v0.2d, #0
  add x1, x3, #1024
  movz x5, #16
  .p2align 4
Lfastpq_dsa_verify_c87_neon_loop1:
  ldr q1, [x4], #16
  ssubl v2.8h, v0.8b, v1.8b
  ssubl2 v1.8h, v0.16b, v1.16b
  sxtl v3.4s, v2.4h
  sxtl2 v2.4s, v2.8h
  stp q3, q2, [x1], #32
  sxtl v2.4s, v1.4h
  sxtl2 v3.4s, v1.8h
  stp q2, q3, [x1], #32
  subs x5, x5, #1
  b.ne Lfastpq_dsa_verify_c87_neon_loop1
  mov x6, x3
  add x7, x3, #1024
  bl fastpq_dsa_plain_head_neon
  mov x6, x0
  mov x7, x3
  bl fastpq_dsa_forward_tail_neon
  ldp x29, x30, [sp, #0]
  ldp d8, d9, [sp, #16]
  ldp d10, d11, [sp, #32]
  ldp d12, d13, [sp, #48]
  ldp d14, d15, [sp, #64]
  add sp, sp, #80
  .cfi_def_cfa 31, 0
  .cfi_restore 29
  .cfi_restore 30
  .cfi_restore 72
  .cfi_restore 73
  .cfi_restore 74
  .cfi_restore 75
  .cfi_restore 76
  .cfi_restore 77
  .cfi_restore 78
  .cfi_restore 79
  ret
FASTP_END fastpq_dsa_verify_c87_neon

FASTP_RODATA dsa_neon
  .p2align 6, 0
Ldsa_neon_rounds:
  .quad 0x1, 0x8082, 0x800000000000808a, 0x8000000080008000, 0x808b, 0x80000001, 0x8000000080008081, 0x8000000000008009
  .quad 0x8a, 0x88, 0x80008009, 0x8000000a, 0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003
  .quad 0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008
  .p2align 6, 0
Ldsa_neon_squeeze40:
  .byte 0x0, 0x1, 0x2, 0x3, 0x4, 0x8, 0x9, 0xa, 0xb, 0xc, 0x10, 0x11, 0x12, 0x13, 0x14, 0x18, 0x9, 0xa, 0xb, 0xc, 0x10, 0x11, 0x12, 0x13, 0x14, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x20, 0x21, 0x2, 0x3, 0x4, 0x8, 0x9, 0xa, 0xb, 0xc, 0x10, 0x11, 0x12, 0x13, 0x14, 0x18, 0x19, 0x1a, 0xb, 0xc, 0x10, 0x11, 0x12, 0x13, 0x14, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x20, 0x21, 0x22, 0x23
  .byte 0x4, 0x8, 0x9, 0xa, 0xb, 0xc, 0x10, 0x11, 0x12, 0x13, 0x14, 0x18, 0x19, 0x1a, 0x1b, 0x1c
  .p2align 6, 0
Ldsa_neon_squeeze52:
  .byte 0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x10, 0x11, 0x12, 0x3, 0x4, 0x5, 0x6, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x6, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x19, 0x1a, 0xb, 0xc, 0xd, 0xe, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x19, 0x1a, 0x1b, 0x1c, 0x1d
  .byte 0xe, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x20, 0x21, 0x2, 0x3, 0x4, 0x5, 0x6, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x10, 0x11, 0x12, 0x13, 0x14, 0x5, 0x6, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
  .byte 0xff, 0xff, 0xff, 0x8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
  .byte 0xff, 0xff, 0xff, 0xff, 0x8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
  .p2align 6, 0
Ldsa_neon_up20:
  .long 0xc, 0x0, 0xc, 0x0
  .p2align 6, 0
Ldsa_neon_down20:
  .quad 0xfffffffffffffff4, 0xfffffffffffffff4
  .p2align 6, 0
Ldsa_neon_up26:
  .long 0x6, 0x0, 0x6, 0x0
  .p2align 6, 0
Ldsa_neon_down26:
  .quad 0xfffffffffffffffa, 0xfffffffffffffffe
  .p2align 6, 0
Ldsa_neon_head:
  .long 0x7fe001, 0x0, 0xffc97e01, 0xc9705d85, 0x397567, 0x3983c77f, 0x396569, 0x3973c57e, 0xffcf262a, 0xcf19f0de, 0xffd3ff72, 0xd3f46f74, 0xffd00032, 0xcff42f6c, 0xffcf266a, 0xcf1a30ee
  .long 0xfff6d1ad, 0xf6cf60eb, 0x360dd5, 0x361b5b6b, 0x28edb0, 0x28f7eda9, 0x207fe4, 0x208805c0, 0x397283, 0x3980e2c6, 0xfff0a949, 0xf0a5727b, 0x88192, 0x883b2dc, 0xffed5dc7, 0xed591d6d
  .long 0xfffe0000, 0xfffe0000, 0xfffe0000, 0xfffe0000, 0xfff80000, 0xfff80000, 0xfff80000, 0xfff80000
  .p2align 6, 0
Ldsa_neon_fields10:
  .byte 0x0, 0x1, 0xff, 0xff, 0x1, 0x2, 0xff, 0xff, 0x2, 0x3, 0xff, 0xff, 0x3, 0x4, 0xff, 0xff, 0x3, 0x4, 0xff, 0xff, 0x4, 0x5, 0xff, 0xff, 0x5, 0x6, 0xff, 0xff, 0x6, 0x7, 0xff, 0xff, 0xd, 0x0, 0x0, 0x0, 0xb, 0x0, 0x0, 0x0, 0x9, 0x0, 0x0, 0x0, 0x7, 0x0, 0x0, 0x0
  .p2align 6, 0
Ldsa_neon_tail:
  .long 0xffcc9293, 0xcc85b4d4, 0x0, 0x0, 0x36f72a, 0x3704eacd, 0x30911e, 0x309d44f0, 0x2ee3f1, 0x2ee3f1, 0x137eb9, 0x137eb9, 0x2eefac8d, 0x2eefac8d, 0x138399bf, 0x138399bf
  .long 0xffd7c92f, 0xffd7c92f, 0x3ac6ef, 0x3ac6ef, 0xd7bf1f18, 0xd7bf1f18, 0x3ad5a3f3, 0x3ad5a3f3, 0x6d9, 0xffe277c4, 0xffd76b3b, 0xffe9c8ee, 0x6dab7, 0xe2706053, 0xd7611396, 0xe9c35f04
  .long 0x289838, 0xffe4d5fd, 0xffff18f4, 0x2a4e78, 0x28a26047, 0xe4cf3103, 0xff18ba30, 0x2a590def, 0xffc200b3, 0xc1f12fc8, 0x0, 0x0, 0x29d13f, 0x29dbb59a, 0xffc94672, 0xc938c09e
  .long 0x3fd54c, 0x3fd54c, 0xffced2e9, 0xffced2e9, 0x3fe544d1, 0x3fe544d1, 0xcec69b09, 0xcec69b09, 0xffd05ee0, 0xffd05ee0, 0xfffbd174, 0xfffbd174, 0xd052f51d, 0xd052f51d, 0xfbd06822, 0xfbd06822
  .long 0x120a23, 0x154a8, 0x9b7ff, 0xffc37e86, 0x120ea686, 0x154fd3d, 0x9ba6d88, 0xc36f6252, 0xffc39ff7, 0xffdcf5b3, 0xffcde04d, 0xffc748ae, 0xc390dbb0, 0xdcecee82, 0xcdd3c255, 0xc73a7d11
  .long 0x28a3d2, 0x28adfd2e, 0x0, 0x0, 0xffd0885e, 0xd07c7d7e, 0x2010a2, 0x2018a7ea, 0x2648b4, 0x2648b4, 0x1ef256, 0x1ef256, 0x26524845, 0x26524845, 0x1efa1447, 0x1efa1447
  .long 0x1d90a2, 0x1d90a2, 0xffc5c6d3, 0xffc5c6d3, 0x1d9807c7, 0x1d9807c7, 0xc5b84185, 0xc5b84185, 0xffff935c, 0xc8d0d, 0xf66d5, 0xffda8d7f, 0xff9340d1, 0xc9030f3, 0xf6aaf8d, 0xda842053
  .long 0xffe1cb97, 0x185d96, 0xffc39f30, 0xffc6a297, 0xe1c4083f, 0x1863aebb, 0xc390147e, 0xc6943c82, 0xffe67289, 0xe66c243c, 0x0, 0x0, 0x3887f7, 0x38961c16, 0x11b2c3, 0x11b730a9
  .long 0x2ae59b, 0x2ae59b, 0xffd2789b, 0xffd2789b, 0x2af056c0, 0x2af056c0, 0xd26d36a9, 0xd26d36a9, 0xffef11f4, 0xffef11f4, 0x3f7288, 0x3f7288, 0xef0db790, 0xef0db790, 0x3f82681b, 0x3f82681b
  .long 0xffe6495f, 0xffcbf578, 0x28de06, 0xffc67d8c, 0xe642efef, 0xcbe87285, 0x28e83fbe, 0xc66f283d, 0xffc9d0e2, 0x9b434, 0xfffc2db2, 0xffda88af, 0xc9c35341, 0x9b6a195, 0xfc2cbd37, 0xda7f4f1f
  .long 0xffca38a6, 0xca2b3138, 0x0, 0x0, 0x603a4, 0x605253d, 0xe2bed, 0xe2f78c2, 0x175102, 0x175102, 0x75d59, 0x75d59, 0x1756d787, 0x1756d787, 0x75f30bd, 0x75f30bd
  .long 0x1187ba, 0x1187ba, 0xffd2cca8, 0xffd2cca8, 0x118c1ce4, 0x118c1ce4, 0xd2c158b1, 0xd2c158b1, 0xffc0bba8, 0xffe4f3d4, 0x21762a, 0xffe5a590, 0xc0abd374, 0xe4ed0f7a, 0x217e895f, 0xe59ef7f3
  .long 0x246e39, 0xffc8e39a, 0xfffbe758, 0xffcf7858, 0x2477568d, 0xc8d5cfe2, 0xfbe6519d, 0xcf6c336e, 0xfff96033, 0xf95e8ab0, 0x0, 0x0, 0x10b72c, 0x10bb5ab5, 0xffca7f34, 0xca71d0df
  .long 0xfff75e9d, 0xfff75e9d, 0x296d8, 0x296d8, 0xf75c742e, 0xf75c742e, 0x2977dda, 0x2977dda, 0x2592ec, 0x2592ec, 0xffcd1f11, 0xffcd1f11, 0x259c52c9, 0x259c52c9, 0xcd1255fb, 0xcd1255fb
  .long 0x392db2, 0x230923, 0x12eb67, 0xffc56df1, 0x393c008e, 0x2311e734, 0x12f022e3, 0xc55f4948, 0x30c31c, 0x285424, 0x13232e, 0xffffcf7f, 0x30cf4f72, 0x285e3b3e, 0x1327f7d8, 0xffcf72dd
  .long 0xa52ee, 0xa55834c, 0x0, 0x0, 0x1f9d15, 0x1fa4fe00, 0xffc2acd3, 0xc29d7ad9, 0xffc06ce7, 0xffc06ce7, 0xffcac581, 0xffcac581, 0xc05cfebf, 0xc05cfebf, 0xcab82f76, 0xcab82f76
  .long 0x1e54e6, 0x1e54e6, 0xffcf36c0, 0xffcf36c0, 0x1e5c7ce2, 0x1e5c7ce2, 0xcf2a8b04, 0xcf2a8b04, 0x2dbfcb, 0x22a0b, 0xfffea32b, 0x26587a, 0x2dcb3d74, 0x22a95a1, 0xfea2d3b8, 0x26621238
  .long 0xffeb5374, 0x95b76, 0xffec01cb, 0xffde261d, 0xeb4e47bb, 0x95dcd61, 0xebfcca5b, 0xde1da4ad, 0xffeb9d80, 0xeb986642, 0x0, 0x0, 0x3177f4, 0x318454b2, 0x20e612, 0x20ee4d51
  .long 0x1a7e79, 0x1a7e79, 0x3978f, 0x3978f, 0x1a851a11, 0x1a851a11, 0x3987516, 0x3987516, 0xffce6816, 0xffce6816, 0x31b859, 0x31b859, 0xce5bad4f, 0xce5bad4f, 0x31c4c9cf, 0x31c4c9cf
  .long 0xfff9000c, 0xffe2ac36, 0x3da604, 0xffcb053b, 0xf8fe4ba1, 0xe2a4df73, 0x3db570e1, 0xcaf7f968, 0x1f1d68, 0xffe350ba, 0xfff381b7, 0xffdec06b, 0x1f25310e, 0xe3498c9d, 0xf37e96bf, 0xdeb81949
  .long 0xffcebf1c, 0xceb2c915, 0x0, 0x0, 0x341c1d, 0x342926e1, 0x1ad873, 0x1adf2a95, 0xffd8a4cb, 0xffd8a4cb, 0x1b4827, 0x1b4827, 0xd89af20b, 0xd89af20b, 0x1b4efa88, 0x1b4efa88
  .long 0xffdb83cf, 0xffdb83cf, 0xffdd9879, 0xffdd9879, 0xdb7aadf5, 0xdb7aadf5, 0xdd8fdd3c, 0xdd8fdd3c, 0xffe73ac6, 0x201fc6, 0xffdbc4fe, 0xffe0f771, 0xe7349356, 0x2027cfb4, 0xdbbbed44, 0xe0efad29
  .long 0x8f201, 0xffee0023, 0x80e6d, 0xffd6238d, 0x8f43dfe, 0xedfba20d, 0x810710c, 0xd6191399, 0x1a2877, 0x1a2f028c, 0x0, 0x0, 0xfff38680, 0xf38360f1, 0xffc9753e, 0xc9679853
  .long 0x35225e, 0x35225e, 0xffc02c7d, 0xffc02c7d, 0x352fa980, 0x352fa980, 0xc01c84a1, 0xc01c84a1, 0xffec29d0, 0xffec29d0, 0xffdbf531, 0xffdbf531, 0xec24d95e, 0xec24d95e, 0xdbec2c53, 0xdbec2c53
  .long 0xffe97687, 0x1e6d3e, 0x2603bd, 0xffeabdf9, 0xe970e366, 0x1e74dafa, 0x260d4004, 0xeab8a754, 0x7c017, 0xffeddfd3, 0xfff4f0bc, 0xffe401e2, 0x7c20772, 0xeddb49f7, 0xf4edf794, 0xe3fae0f0
  .long 0x2571df, 0x257b3d84, 0x0, 0x0, 0x3952f6, 0x39614de1, 0xffe27649, 0xe26ee4f4, 0xffebe4d2, 0xffebe4d2, 0x258ecb, 0x258ecb, 0xebdfca1b, 0xebdfca1b, 0x259830c1, 0x259830c1
  .long 0x2e534c, 0x2e534c, 0x97a6c, 0x97a6c, 0x2e5ee35c, 0x2e5ee35c, 0x97ccb20, 0x97ccb20, 0xffd1b572, 0xfffad60c, 0x2867ba, 0x2decd4, 0xd1a9dcd4, 0xfad4c13b, 0x2871d625, 0x2df851b8
  .long 0xffd8218b, 0x3f4cf5, 0xb7009, 0xffc29e22, 0xd8179134, 0x3f5ccbb4, 0xb72e5a3, 0xc28ec62c, 0x1649ee, 0x164f81b4, 0x0, 0x0, 0xffe5cd04, 0xe5c675d2, 0xffc3ba1b, 0xc3ab063a
  .long 0x3b8820, 0x3b8820, 0xffed485b, 0xffed485b, 0x3b97054a, 0x3b97054a, 0xed43ac10, 0xed43ac10, 0x2ca4f8, 0x2ca4f8, 0x337caa, 0x337caa, 0x2cb023b0, 0x2cb023b0, 0x33898bfc, 0x33898bfc
  .long 0x3cbd37, 0x273333, 0xffe75956, 0x1a4b5d, 0x3ccc69a1, 0x273d01f2, 0xe7532afc, 0x1a51f148, 0x196926, 0x1ef206, 0x11c14e, 0xffcc96c7, 0x196f81ae, 0x1ef9c433, 0x11c5bf4c, 0xcc89e9e1
  .long 0xfff631bc, 0xf62f47e6, 0x0, 0x0, 0xffd3ca5e, 0xd3bf4e2c, 0x30b622, 0x30c25233, 0x14b2a0, 0x14b2a0, 0xffd5a535, 0xffd5a535, 0x14b7cdca, 0x14b7cdca, 0xd59a9bfc, 0xd59a9bfc
  .long 0x28f186, 0x28f186, 0xffd5995c, 0xffd5995c, 0x28fbc49f, 0x28fbc49f, 0xd58ec005, 0xd58ec005, 0x3cf42f, 0xffffd199, 0xffeb166b, 0x2e1669, 0x3d036f62, 0xffd18d64, 0xeb112f76, 0x2e21f120
  .long 0x3352d6, 0x34760, 0x85260, 0xfff43e77, 0x335fad85, 0x3483206, 0x854750d, 0xf43b85f9, 0xffc94bb6, 0xc93e05ef, 0x0, 0x0, 0x87f38, 0x8815845, 0x3b0e6d, 0x3b1d33d7
  .long 0xffcb166f, 0xffcb166f, 0x234a86, 0x234a86, 0xcb0931b6, 0xcb0931b6, 0x23535a90, 0x23535a90, 0xfff60825, 0xfff60825, 0xfff8fe65, 0xfff8fe65, 0xf605a67e, 0xf605a67e, 0xf8fca437, 0xf8fca437
  .long 0x2f6316, 0xffef2a10, 0x7c0f1, 0xfff78d0a, 0x2f6ef15d, 0xef25d998, 0x7c2e1a9, 0xf78aeccc, 0xd1ff0, 0x345824, 0x223d4, 0xffe8e558, 0xd2338b4, 0x34653ce6, 0x2245d13, 0xe8df9012
  .long 0x2af697, 0x2b015700, 0x0, 0x0, 0x2c83da, 0x2c8efd66, 0x1c496e, 0x1c5081e8, 0x5528c, 0x5528c, 0xfffaff58, 0xfffaff58, 0x553e0ee, 0x553e0ee, 0xfafe1790, 0xfafe1790
  .long 0xf6e17, 0xf6e17, 0xffdc13d9, 0xffdc13d9, 0xf71f35e, 0xf71f35e, 0xdc0adbff, 0xdc0adbff, 0xffdea884, 0x2faa32, 0x23fc65, 0xffde8941, 0xdea02c4e, 0x2fb61f28, 0x24056611, 0xde80e17b
  .long 0xffd200ec, 0xffe5cdb2, 0x2ca5e6, 0xfffa01fd, 0xd1f569b7, 0xe5c723fd, 0x2cb111eb, 0xfa007d2b, 0x22d8d5, 0x22e18d1e, 0x0, 0x0, 0x330e2b, 0x331af156, 0x1c5b70, 0x1c628869
  .long 0xffc5bb7d, 0xffc5bb7d, 0xffe2ab33, 0xffe2ab33, 0xc5ace8af, 0xc5ace8af, 0xe2a3dc32, 0xe2a3dc32, 0xffdddeca, 0xffdddeca, 0x1a9e7b, 0x1a9e7b, 0xddd63fd4, 0xddd63fd4, 0x1aa52414, 0x1aa52414
  .long 0xfffb6063, 0x35e1dd, 0xffc35aab, 0xffc66add, 0xfb5f3ad8, 0x35ef586a, 0xc34b7e59, 0xc65c7490, 0x1cfe14, 0xfff411cd, 0x10170e, 0xfff4d6d6, 0x1d05551b, 0xf40ed0cc, 0x101b14a5, 0xf4d40b19
  .p2align 6, 0
Ldsa_neon_cyclic:
  .long 0x7fe001, 0x0, 0x3681ff, 0x368fa27b, 0xffc69a97, 0xc68c3a82, 0xffc68a99, 0xc67c3881, 0x30d996, 0x30e5cf12, 0x2c008e, 0x2c0b908c, 0x2fffce, 0x300bd094, 0x30d9d6, 0x30e60f22
  .p2align 6, 0
Ldsa_neon_twist:
  .long 0x1, 0x12a239, 0x30d996, 0xffdf801c, 0x100, 0x12a6e293, 0x30e5cf12, 0xdf77fa40, 0x1, 0xffdd272b, 0x12a239, 0x146280, 0x100, 0xdd1e72e2, 0x12a6e293, 0x146799be
  .long 0x3681ff, 0xffd50969, 0xfff77e6e, 0xfff5ad12, 0x368fa27b, 0xd4fea900, 0xf77c4d24, 0xf5aa7cb4, 0x1, 0xffe3a490, 0xffdd272b, 0xffdf19ee, 0x100, 0xe39d7797, 0xdd1e72e2, 0xdf11b2af
  .long 0xffc69a97, 0xffe3b692, 0x36b44a, 0x3d532d, 0xc68c3a82, 0xe3af7e18, 0x36c1fa11, 0x3d628527, 0x3681ff, 0xffccf1d5, 0xffd50969, 0xffce880c, 0x368fa27b, 0xcce50eaa, 0xd4fea900, 0xce7bab4e
  .long 0xffc68a99, 0xffd37c26, 0x9ce44, 0xffe062eb, 0xc67c3881, 0xd371029a, 0x9d0b81a, 0xe05b0200, 0x1, 0xffe56185, 0xffe3a490, 0xffce47a7, 0x100, 0xe55adbec, 0xe39d7797, 0xce3b3631
  .long 0x30d996, 0x23ec27, 0xffc4f193, 0x30c940, 0x30e5cf12, 0x23f52401, 0xc4e2cc29, 0x30d574fc, 0xffc69a97, 0x1d54cd, 0xffe3b692, 0xfffc6871, 0xc68c3a82, 0x1d5c23ce, 0xe3af7e18, 0xfc678aea
  .long 0x2c008e, 0x500a8, 0xffcf49de, 0x353a7f, 0x2c0b908c, 0x501e870, 0xcf3dadcd, 0x3547d08a, 0x3681ff, 0x222136, 0xffccf1d5, 0x3197ea, 0x368fa27b, 0x2229c02c, 0xcce50eaa, 0x31a452b1
  .long 0x2fffce, 0xfff091e9, 0xfff780c8, 0xffe1ab1a, 0x300bd094, 0xf08e0ca2, 0xf77ea7bb, 0xe1a3831e, 0xffc68a99, 0x3a4483, 0xffd37c26, 0xffe58187, 0xc67c3881, 0x3a531751, 0xd371029a, 0xe57ae5ef
  .long 0x30d9d6, 0xfffaad74, 0x2c35a2, 0x3f9319, 0x30e60f22, 0xfaac1f12, 0x2c40b1d4, 0x3fa30141, 0xffff8020, 0xffeb1069, 0x3d5602, 0x3593e0, 0xff800001, 0xeb0b2bf5, 0x3d655adc, 0x35a147e7
  .long 0xffe399c2, 0xfffe865e, 0x327a62, 0xe9e3a, 0xe392a6e3, 0xfe85ff83, 0x3287035c, 0xea1e25b, 0x35239a, 0xffeebdf5, 0xffeca8cc, 0x1dad9b, 0x3530e5cf, 0xeeb9a38b, 0xeca3f524, 0x1db50807
  .long 0xfff1e300, 0x209957, 0x2e1ee7, 0x3cca68, 0xf1df77fa, 0x20a17f1f, 0x2e2a7140, 0x3cd99dee, 0x34397b, 0xffe6924e, 0x1996f5, 0xffdd256f, 0x34468c3b, 0xe68bf12f, 0x199d5c24, 0xdd1cb673
  .long 0x248637, 0xffd923f2, 0xffc2ebf5, 0x3ae7e5, 0x248f5a8e, 0xd91a38dc, 0xc2dcaca5, 0x3af6a233, 0x391dc1, 0xffee4e7e, 0x2bfa01, 0x1b1694, 0x392c0b91, 0xee4a10a8, 0x2c0501e8, 0x1b1d5b21
  .long 0xffea4f52, 0x18ca16, 0x1aa3bb, 0x57c76, 0xea49e4a5, 0x18d049e1, 0x1aaa6564, 0x57dd56a, 0xb662, 0x6ee29, 0xffe528e1, 0xffdb959e, 0xb68fa2, 0x6efe4eb, 0xe52229c0, 0xdb8c8169
  .long 0xffc9053e, 0xfff2d69a, 0x128558, 0xffe59a9e, 0xc8f77c4d, 0xf2d34eee, 0x1289fa5a, 0xe5940336, 0x1929c0, 0xffd5c745, 0xb6db2, 0x1c1da, 0x19300bd1, 0xd5bcb482, 0xb708e0d, 0x1c24a8f
  .long 0xffd7e112, 0x324f64, 0xffc2e64e, 0x157bfd, 0xd7d70812, 0x325bfa9a, 0xc2d7043b, 0x15815d2c, 0x3339ab, 0x9e082, 0x3eaaa5, 0x33d3e3, 0x33467c39, 0x9e2faab, 0x3eba5317, 0x33e0dacf
  .long 0xffc1562d, 0xfff6307f, 0x37a70a, 0x3a062d, 0xc1467f1d, 0xf62e0a96, 0x37b4f6ce, 0x3a14b1b8, 0x152b9a, 0x317840, 0xffc6092d, 0x60580, 0x1530e60f, 0x3184a0c5, 0xc5faac1f, 0x60701b4
  .long 0xffd6938e, 0xffc230d7, 0xffcff74d, 0xffe558e0, 0xd689309f, 0xc2215fd4, 0xcfeb4832, 0xe55234c3, 0xffc69a97, 0xf56b7, 0x2c008e, 0xffc9f22b, 0xc68c3a82, 0xf5a8d85, 0x2c0b908c, 0xc9e4a495
  .long 0x30d996, 0xffe9b612, 0xffdf801c, 0x198d77, 0x30e5cf12, 0xe9b07e4c, 0xdf77fa40, 0x1993dbc4, 0x2fffce, 0xffda8e21, 0xffd71250, 0xffd75c2e, 0x300bd094, 0xda84c27c, 0xd7081257, 0xd75202d2
  .long 0x12a239, 0x3c45e5, 0x146280, 0xffee4d3d, 0x12a6e293, 0x3c54f9c6, 0x146799be, 0xee48cf57, 0xf56b7, 0x1d89b7, 0x69fcd, 0xffdfef5e, 0xf5a8d85, 0x1d911b0c, 0x6a17550, 0xdfe75816
  .long 0xfff77e6e, 0x1a32fc, 0xfff5ad12, 0xffc77809, 0xf77c4d24, 0x1a398a2e, 0xf5aa7cb4, 0xc769e3ea, 0xffc68d7d, 0xffc6ad0a, 0x35c75a, 0x2f77a2, 0xc67f1d3a, 0xc69eb21f, 0x35d4cec8, 0x2f838282
  .long 0xffdd272b, 0xffcc8356, 0xffdf19ee, 0xffc08d78, 0xdd1e72e2, 0xcc767404, 0xdf11b2af, 0xc07d97e5, 0xffe9b612, 0xfff68594, 0x3580cc, 0x3a392d, 0xe9b07e4c, 0xf68334e0, 0x358e2f21, 0x3a47be7b
  .long 0x36b44a, 0x12b7a5, 0x3d532d, 0x2d8765, 0x36c1fa11, 0x12bc53f0, 0x3d628527, 0x2d92c957, 0xffe5d789, 0xffda7135, 0xfff1d413, 0xffe10daa, 0xe5d0fd74, 0xda67cf3f, 0xf1d0873e, 0xe105ebb9
  .long 0xffd50969, 0xffd35b08, 0xffce880c, 0x10ee0c, 0xd4fea900, 0xd34fdc50, 0xce7bab4e, 0x10f24870, 0xffda8e21, 0xffd1acb4, 0xffef48d4, 0xffe26f5e, 0xda84c27c, 0xd1a11ca4, 0xef44a54b, 0xe267f839
  .long 0x9ce44, 0xffc477e0, 0xffe062eb, 0xffd51a65, 0x9d0b81a, 0xc468fab6, 0xe05b0200, 0xd50fa940, 0x3140e4, 0x141b2e, 0xfff9fc5c, 0xffd9b74c, 0x314d36eb, 0x142035e5, 0xf9fadac3, 0xd9adb7bb
  .long 0x37d5a5, 0xffe3ba89, 0x2c4328, 0xffd7af97, 0x37e39d78, 0xe3b37616, 0x2c4e3b36, 0xd7a580b1, 0xdb8e6, 0x113922, 0x8b0c1, 0xffcbc67d, 0xdbc54fa, 0x113d713a, 0x8b2edaa, 0xcbb96bc3
  .long 0x363752, 0x2e5a15, 0xffe038c9, 0xffc64802, 0x3644e2cc, 0x2e65ae0f, 0xe030d575, 0xc63990d8, 0x1f2ecb, 0xffe9d793, 0xffd43833, 0x3f9593, 0x1f369868, 0xe9d207ae, 0xd42d3ea7, 0x3fa57be0
  .long 0x36d5f7, 0x2e04e, 0xffc78a88, 0x19efcc, 0x36e3af7e, 0x2e1063c, 0xc77c678b, 0x19f6495e, 0x24946a, 0xfffa4213, 0xffec0269, 0xffcaf4e2, 0x249d911b, 0xfa40a334, 0xebfd6882, 0xcae79c51
  .long 0x10cb0a, 0x19526d, 0xffc0c51a, 0x3c250b, 0x10cf3dae, 0x1958c2fe, 0xc0b547d1, 0x3c34178d, 0x3956c8, 0x603aa, 0x2c6d83, 0x671d3, 0x396520d5, 0x6052b3f, 0x2c78a0cf, 0x6736fcf
  .long 0x154792, 0x26e47f, 0xb2ed8, 0xffd90d92, 0x154ce50f, 0x26ee3a41, 0xb31a453, 0xd903d343, 0x219b3, 0x47370, 0xfff5dced, 0x183661, 0x21a398a, 0x4748d1a, 0xf5da63ad, 0x183c6fec
  .long 0x1bf081, 0x2b0de7, 0xfff2e4eb, 0x2d662, 0x1bf77ea8, 0x2b18acd5, 0xf2e1a383, 0x2d717c0, 0xffc01c79, 0xffdce058, 0xffdcf738, 0xffea75f9, 0xc00c7c9f, 0xdcd78e2a, 0xdcee73e3, 0xea709550
  .long 0xffecd83c, 0x12e1d7, 0x3c5662, 0xfff139ef, 0xecd37103, 0x12e6907e, 0x3c657ae6, 0xf1363cad, 0xfffac7ed, 0xffc5b67e, 0xffce9501, 0xffcbab54, 0xfac69eb2, 0xc5a7e86f, 0xce88a38c, 0xcb9e3bf8
  .long 0x2f2076, 0x1b3c63, 0xfff3c2b3, 0x2f8dd7, 0x2f2c40b2, 0x1b433396, 0xf3bfa301, 0x2f99bd10, 0xe4844, 0x39200b, 0xe86f, 0x2df4ed, 0xe4bd6d9, 0x392e5623, 0xe8a928, 0x2e006cbf
  .long 0x3681ff, 0xfff77e6e, 0x2fffce, 0xffd71250, 0x368fa27b, 0xf77c4d24, 0x300bd094, 0xd7081257, 0xffc69a97, 0x36b44a, 0xf56b7, 0x69fcd, 0xc68c3a82, 0x36c1fa11, 0xf5a8d85, 0x6a17550
  .long 0xffc68a99, 0x9ce44, 0xffc68d7d, 0x35c75a, 0xc67c3881, 0x9d0b81a, 0xc67f1d3a, 0x35d4cec8, 0x30d996, 0xffc4f193, 0xffe9b612, 0x3580cc, 0x30e5cf12, 0xc4e2cc29, 0xe9b07e4c, 0x358e2f21
  .long 0x2c008e, 0xffcf49de, 0xffe5d789, 0xfff1d413, 0x2c0b908c, 0xcf3dadcd, 0xe5d0fd74, 0xf1d0873e, 0x2fffce, 0xfff780c8, 0xffda8e21, 0xffef48d4, 0x300bd094, 0xf77ea7bb, 0xda84c27c, 0xef44a54b
  .long 0x30d9d6, 0x2c35a2, 0x3140e4, 0xfff9fc5c, 0x30e60f22, 0x2c40b1d4, 0x314d36eb, 0xf9fadac3, 0x12a239, 0x7019b, 0x3c45e5, 0x32e0ef, 0x12a6e293, 0x7035bc9, 0x3c54f9c6, 0x32edaa05
  .long 0xffdf801c, 0x2a66a4, 0x368ac2, 0x2d3358, 0xdf77fa40, 0x2a713ffb, 0x369867ad, 0x2d3ea74f, 0xf56b7, 0xffdcb57a, 0x1d89b7, 0xfffd6928, 0xf5a8d85, 0xdcaca570, 0x1d911b0c, 0xfd688226
  .long 0xffc9f22b, 0x2a5acb, 0xffe5278d, 0xfff8a2a7, 0xc9e4a495, 0x2a656404, 0xe520d56b, 0xf8a0cf43, 0xfff77e6e, 0x9f7db, 0x1a32fc, 0xffda6d14, 0xf77c4d24, 0x9fa5982, 0x1a398a2e, 0xda63ad37
  .long 0xffd71250, 0xffd70e7a, 0xc7980, 0xffee7846, 0xd7081257, 0xd7043b61, 0xc7c9f0f, 0xee73e31c, 0xffc68d7d, 0x34e991, 0xffc6ad0a, 0x8a163, 0xc67f1d3a, 0x34f6ce4a, 0xc69eb21f, 0x8a38bd2
  .long 0x92e53, 0xffeb4d60, 0xffcbe3e3, 0xffe8aefe, 0x9309f15, 0xeb483236, 0xcbd6d91f, 0xe8a92879, 0xffea6287, 0x2c0c1b, 0xffd4d743, 0x3f7051, 0xea5d1e73, 0x2c172070, 0xd4cc7674, 0x3f80308d
  .long 0xffc02462, 0x3b7ce2, 0x189deb, 0x2c2588, 0xc014679a, 0x3b8bc47a, 0x18a413d4, 0x2c3093cd, 0xfff6ebf6, 0x50733, 0x35e906, 0xfff8bc72, 0xf6e9b07e, 0x5087513, 0x35f68335, 0xf8baa0b7
  .long 0xffc4a86d, 0x3444ca, 0x3c9348, 0xffc8285a, 0xc49993dc, 0x3451de0f, 0x3ca27023, 0xc81a6108, 0xffdb3ff4, 0x11c728, 0x2d8758, 0x11d32c, 0xdb36c1fa, 0x11cb9ac3, 0x2d92bc54, 0x11d7a1c5
  .long 0x198040, 0x2ff0b9, 0x3eb034, 0xffcd43dc, 0x1986a175, 0x2ffcb7ce, 0x3ebfe37b, 0xcd372a30, 0x3b56f8, 0x80ed6, 0xffe56111, 0x115897, 0x3b65d0fd, 0x810da26, 0xe55a67cf, 0x115cee19
  .long 0xffd9c79f, 0xffcc8d0e, 0x135fd8, 0xffea208c, 0xd9be0ed0, 0xcc802e73, 0x1364b105, 0xea1b12f1, 0xffcb6229, 0xffea035c, 0xfffbd45b, 0x16e71d, 0xcb54fea9, 0xe9fddba3, 0xfbd34fdc, 0x16ecd808
  .long 0xfff6f7ed, 0x2febae, 0xffe819d6, 0x2bf919, 0xf6f5aa7d, 0x2ff7ab8b, 0xe813db27, 0x2c0419ae, 0xffef5eae, 0xfff87a1f, 0x25c82d, 0x336035, 0xef5a84c2, 0xf8783d1e, 0x25d1a11d, 0x336d0fdd
  .long 0xffe8dd1c, 0x35878a, 0xffe7aa9c, 0x14d94a, 0xe8d75203, 0x3594eed1, 0xe7a48552, 0x14de8177, 0xffde124e, 0xfff7f4e0, 0xfc078, 0xdcbbd, 0xde09d0b8, 0xf7f2dcc7, 0xfc468fb, 0xdcf30b1
  .long 0xffd34107, 0xffead1ed, 0x2ebf1e, 0x1c5472, 0xd335d4cf, 0xeacca052, 0x2ecad056, 0x1c5b88a9, 0xe2dc1, 0xacddd, 0xffe919db, 0xffd8d092, 0xe314d37, 0xad0910f, 0xe9142036, 0xd8c6c3ff
  .long 0xffc9c10d, 0x173d2c, 0xffe5adfb, 0xffd44a44, 0xc9b37a4b, 0x1742fc91, 0xe5a7650e, 0xd43f542d, 0xffc68a99, 0xffc68d7d, 0x30d9d6, 0x92e53, 0xc67c3881, 0xc67f1d3a, 0x30e60f22, 0x9309f15
  .long 0x2c008e, 0xffe5d789, 0xffc9f22b, 0x3dff4d, 0x2c0b908c, 0xe5d0fd74, 0xc9e4a495, 0x3e0ed038, 0x30d9d6, 0x3140e4, 0x92e53, 0x336d6d, 0x30e60f22, 0x314d36eb, 0x9309f15, 0x337a4b2c
  .long 0xffdf801c, 0x368ac2, 0x198d77, 0x36b98e, 0xdf77fa40, 0x369867ad, 0x1993dbc4, 0x36c73f62, 0xffc9f22b, 0xffe5278d, 0x3dff4d, 0xffcf6ee2, 0xc9e4a495, 0xe520d56b, 0x3e0ed038, 0xcf62bb10
  .long 0xffd71250, 0xc7980, 0xffd75c2e, 0xffd62ec1, 0xd7081257, 0xc7c9f0f, 0xd75202d2, 0xd6244a66, 0x92e53, 0xffcbe3e3, 0x336d6d, 0xffc908d6, 0x9309f15, 0xcbd6d91f, 0x337a4b2c, 0xc8fb1533
  .long 0x146280, 0x240acf, 0xffee4d3d, 0x42e8c, 0x146799be, 0x2413d3ad, 0xee48cf57, 0x42f97de, 0x198d77, 0x226787, 0x36b98e, 0xffc53911, 0x1993dbc4, 0x227022c4, 0x36c73f62, 0xc52a5c0d
  .long 0x69fcd, 0x3fd383, 0xffdfef5e, 0x312d17, 0x6a17550, 0x3fe37b5f, 0xdfe75816, 0x313964f7, 0x3dff4d, 0xffe4b7d9, 0xffcf6ee2, 0xffec8147, 0x3e0ed038, 0xe4b10578, 0xcf62bb10, 0xec7c6641
  .long 0xfff5ad12, 0x13d630, 0xffc77809, 0x2fa120, 0xf5aa7cb4, 0x13db26a2, 0xc769e3ea, 0x2fad0ae3, 0xffd75c2e, 0x247c31, 0xffd62ec1, 0x2836d1, 0xd75202d2, 0x2485520b, 0xd6244a66, 0x2840e0e8
  .long 0x35c75a, 0xffcadda2, 0x2f77a2, 0xffc02ab4, 0x35d4cec8, 0xcad05680, 0x2f838282, 0xc01abb2f, 0x336d6d, 0x275b35, 0xffc908d6, 0xffd11c0f, 0x337a4b2c, 0x27650df5, 0xc8fb1533, 0xd1105373
  .long 0x8dcda, 0xfff11fbe, 0xffc3cf8d, 0xffd742f7, 0x8df11b3, 0xf11c051f, 0xc3c07d98, 0xd738c583, 0xffe175ed, 0xffc6b83c, 0x39f5af, 0x3bc6b2, 0xe16e48cf, 0xc6a9e6ec, 0x3a042f98, 0x3bd5a6f2
  .long 0x1a2f01, 0xfffc9622, 0xffe9bfd9, 0xffc34bc1, 0x1a358e2f, 0xfc954759, 0xe9ba47be, 0xc33c909e, 0x39287a, 0x3890e9, 0xfff74759, 0xfff71877, 0x3936c73f, 0x389f1053, 0xf7452a5c, 0xf7163ca1
  .long 0xffe9c2f3, 0xffe997c0, 0xffcdba27, 0xffd9acaa, 0xe9bd6285, 0xe99224b6, 0xcdad92c9, 0xd9a31311, 0xffd0ebaf, 0x118da0, 0xfff4b40d, 0xfffe9b8a, 0xd0dfe758, 0x1192045e, 0xf4b13965, 0xfe9b30cf
  .long 0xfff67434, 0x1ed9d3, 0x2ad64e, 0xffd409ab, 0xf671d087, 0x1ee18b25, 0x2ae105ec, 0xd3feab03, 0xecbaf, 0xffe2e720, 0xffdc7561, 0xffe22508, 0xecf62bb, 0xe2dfd830, 0xdc6c7c66, 0xe21d8fa0
  .long 0xfff9d008, 0xffde138f, 0xfffa126e, 0x26a880, 0xf9ce7bab, 0xde0b1208, 0xfa10f248, 0x26b22c3e, 0xfffb4898, 0x366a52, 0xfff033a1, 0xfffa0267, 0xfb4769e4, 0x3677ef8f, 0xf02fad0b, 0xfa00e746
  .long 0x15e9c9, 0xffde625c, 0xffd0ee2f, 0xffff7668, 0x15ef44a5, 0xde59f2c0, 0xd0e267f8, 0xff764592, 0x1f4e4f, 0xffff247b, 0x17a257, 0x1da135, 0x1f56244a, 0xff244413, 0x17a840e1, 0x1da89eec
  .long 0xa5dc3, 0xb7560, 0xffcd61ba, 0xfffbbd80, 0xa605b02, 0xb783df9, 0xcd550fa9, 0xfbbc6f24, 0x2f23b8, 0x76ee, 0x25b6ab, 0x1bd068, 0x2f2f8383, 0x770bc2, 0x25c01abb, 0x1bd75da0
  .long 0xffd2057c, 0xffc3a5a9, 0xffd9e337, 0x116996, 0xd1f9fadb, 0xc3968f1d, 0xd9d9adb8, 0x116df159, 0x14c3c9, 0xffe32005, 0xfff852fc, 0xffec84d9, 0x14c8fb15, 0xe318cb6d, 0xf8511053, 0xec7ff925
  .p2align 6, 0
Ldsa_neon_barrett:
  .long 0x7fe001, 0x40100381, 0x0, 0x0
  .p2align 6, 0
Ldsa_neon_threes:
  .byte 0x0, 0x1, 0x2, 0x4, 0x5, 0x6, 0x8, 0x9, 0xa, 0xc, 0xd, 0xe, 0xff, 0xff, 0xff, 0xff
  .p2align 6, 0
Ldsa_neon_bits:
  .byte 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80
  .p2align 6, 0
Ldsa_neon_fields18:
  .byte 0xff, 0x0, 0x1, 0x2, 0xff, 0x2, 0x3, 0x4, 0xff, 0x4, 0x5, 0x6, 0xff, 0x6, 0x7, 0x8, 0xff, 0x7, 0x8, 0x9, 0xff, 0x9, 0xa, 0xb, 0xff, 0xb, 0xc, 0xd, 0xff, 0xd, 0xe, 0xf, 0x6, 0x0, 0x0, 0x0, 0x4, 0x0, 0x0, 0x0, 0x2, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0
  .p2align 6, 0
Ldsa_neon_fields20:
  .byte 0x0, 0x1, 0x2, 0x3, 0x2, 0x3, 0x4, 0x5, 0x5, 0x6, 0x7, 0x8, 0x7, 0x8, 0x9, 0x9, 0x6, 0x7, 0x8, 0x9, 0x8, 0x9, 0xa, 0xb, 0xb, 0xc, 0xd, 0xe, 0xd, 0xe, 0xf, 0xf, 0xc, 0x0, 0x0, 0x0, 0x8, 0x0, 0x0, 0x0, 0xc, 0x0, 0x0, 0x0, 0x8, 0x0, 0x0, 0x0
FASTP_TEXT
