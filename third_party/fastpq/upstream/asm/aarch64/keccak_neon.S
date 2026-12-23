#include "fastp_asm_a64.h"
/* Written by gen/main.py.
 * The Keccak pool. */

FASTP_TEXT fastpq_keccak_absorb_neon
/* one136 and one168 continue here, with the size of a block in x3. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_absorb_neon
  sub sp, sp, #96
  .cfi_def_cfa 31, 96
  stp x19, x20, [sp, #0]
  stp x21, x22, [sp, #16]
  stp x23, x24, [sp, #32]
  stp x25, x26, [sp, #48]
  stp x27, x28, [sp, #64]
  stp x29, x30, [sp, #80]
  .cfi_offset 19, -96
  .cfi_offset 20, -88
  .cfi_offset 21, -80
  .cfi_offset 22, -72
  .cfi_offset 23, -64
  .cfi_offset 24, -56
  .cfi_offset 25, -48
  .cfi_offset 26, -40
  .cfi_offset 27, -32
  .cfi_offset 28, -24
  .cfi_offset 29, -16
  .cfi_offset 30, -8
  sub sp, sp, #96
  .cfi_def_cfa 31, 192
  ldp x30, x29, [x0]
  ldp x28, x27, [x0, #16]
  ldp x26, x25, [x0, #32]
  ldp x24, x23, [x0, #48]
  ldp x22, x21, [x0, #64]
  ldp x20, x19, [x0, #80]
  ldp x17, x16, [x0, #96]
  ldp x15, x14, [x0, #112]
  ldp x13, x12, [x0, #128]
  ldp x11, x10, [x0, #144]
  ldp x9, x8, [x0, #160]
  ldp x7, x6, [x0, #176]
  ldr x5, [x0, #192]
  stp x0, x1, [sp, #16]
  ror x29, x29, #44
  ror x28, x28, #44
  stp x2, x3, [sp, #48]
  ror x25, x25, #29
  ror x24, x24, #20
  ror x23, x23, #3
  ror x22, x22, #45
  ror x21, x21, #62
  ror x20, x20, #1
  ror x19, x19, #7
  ror x17, x17, #26
  ror x16, x16, #8
  ror x15, x15, #18
  ror x14, x14, #27
  ror x13, x13, #36
  ldr x2, [sp, #24]
  ror x12, x12, #10
  ror x11, x11, #16
  ror x10, x10, #57
  ldr x4, [sp, #56]
  ror x9, x9, #63
  ror x8, x8, #56
  ror x7, x7, #39
  ror x6, x6, #41
  ror x5, x5, #2
Lfastpq_keccak_absorb_neon_block:
  tbz x4, #5, Lfastpq_keccak_absorb_neon_short
  ldp x0, x1, [x2, #136]
  eor x12, x12, x0, ror #10
  eor x11, x11, x1, ror #16
  ldp x0, x1, [x2, #152]
  eor x10, x10, x0, ror #57
  eor x9, x9, x1, ror #63
Lfastpq_keccak_absorb_neon_short:
  FASTP_ADR x0, Lkeccak_neon_rounds01
  add x4, x2, x4
  str x0, [sp, #8]
  ldp x0, x1, [x2]
  str x4, [sp, #24]
  eor x30, x30, x0
  eor x29, x29, x1, ror #44
  ldp x0, x1, [x2, #16]
  eor x28, x28, x0, ror #44
  eor x27, x27, x1
  ldp x0, x1, [x2, #32]
  eor x26, x26, x0
  eor x25, x25, x1, ror #29
  ldp x0, x1, [x2, #48]
  eor x24, x24, x0, ror #20
  eor x23, x23, x1, ror #3
  ldp x0, x1, [x2, #64]
  eor x22, x22, x0, ror #45
  eor x21, x21, x1, ror #62
  ldp x0, x1, [x2, #80]
  eor x20, x20, x0, ror #1
  eor x19, x19, x1, ror #7
  ldp x0, x1, [x2, #96]
  eor x17, x17, x0, ror #26
  eor x16, x16, x1, ror #8
  ldp x0, x1, [x2, #112]
  eor x15, x15, x0, ror #18
  ldr x0, [x2, #128]
  eor x14, x14, x1, ror #27
  eor x13, x13, x0, ror #36
  .p2align 6
Lfastpq_keccak_absorb_neon_first:
  eor x2, x11, x16, ror #8
  eor x1, x29, x19, ror #37
  eor x4, x28, x7, ror #5
  eor x0, x26, x21, ror #2
  eor x3, x0, x10, ror #7
  str x27, [sp]
  eor x0, x25, x20, ror #28
  eor x1, x1, x13, ror #8
  eor x1, x1, x24, ror #24
  eor x2, x2, x22, ror #35
  eor x0, x30, x0, ror #35
  eor x4, x4, x12, ror #34
  eor x1, x1, x8, ror #52
  eor x27, x27, x2, ror #48
  eor x2, x0, x14, ror #37
  eor x3, x3, x5, ror #62
  eor x4, x4, x17, ror #18
  eor x27, x27, x6, ror #23
  eor x2, x2, x9, ror #1
  eor x0, x27, x1, ror #21
  eor x4, x4, x23, ror #41
  eor x27, x27, x2, ror #63
  eor x3, x3, x15, ror #46
  eor x2, x2, x4, ror #19
  eor x29, x2, x29, ror #20
  eor x26, x27, x26
  eor x19, x2, x19, ror #57
  eor x1, x3, x1, ror #19
  eor x23, x0, x23, ror #62
  eor x13, x2, x13, ror #28
  eor x8, x2, x8, ror #8
  eor x21, x27, x21, ror #2
  eor x2, x2, x24, ror #44
  eor x4, x3, x4, ror #21
  eor x7, x0, x7, ror #26
  eor x24, x1, x25, ror #35
  eor x9, x1, x9, ror #1
  eor x11, x4, x11, ror #49
  eor x20, x1, x20, ror #63
  eor x25, x27, x15, ror #46
  eor x28, x0, x28, ror #21
  eor x15, x27, x5, ror #62
  eor x3, x1, x14, ror #37
  eor x1, x1, x30
  eor x16, x4, x16, ror #57
  eor x30, x0, x17, ror #39
  eor x5, x27, x10, ror #7
  bic x27, x23, x29, ror #6
  bic x10, x9, x5, ror #10
  bic x14, x5, x16, ror #46
  eor x17, x16, x10, ror #8
  eor x10, x23, x14, ror #63
  bic x14, x11, x30, ror #42
  eor x27, x9, x27, ror #11
  eor x14, x2, x14, ror #22
  bic x16, x16, x23, ror #19
  bic x23, x29, x9, ror #47
  orn x9, x1, x2, ror #20
  eor x12, x0, x12, ror #55
  eor x0, x29, x16, ror #39
  bic x29, x15, x11, ror #56
  bic x2, x30, x2
  eor x16, x5, x23, ror #7
  bic x23, x19, x24, ror #38
  bic x5, x12, x19, ror #6
  eon x9, x9, x15, ror #50
  bic x15, x1, x15, ror #50
  eor x6, x4, x6, ror #24
  eor x2, x1, x2, ror #20
  eor x1, x24, x5, ror #20
  eor x5, x30, x29, ror #30
  bic x30, x26, x6, ror #34
  eor x29, x26, x23, ror #17
  eor x22, x4, x22, ror #20
  bic x23, x25, x22, ror #47
  eor x30, x12, x30, ror #53
  bic x26, x24, x26, ror #9
  bic x12, x6, x12, ror #41
  eor x15, x15, x11, ror #42
  eor x12, x19, x12, ror #17
  ldr x11, [sp, #8]
  eor x19, x6, x26, ror #21
  ldr x24, [x11]
  eor x6, x28, x23, ror #24
  eor x11, x2, x24
  bic x23, x8, x3, ror #25
  ldr x24, [sp]
  eor x2, x4, x24, ror #1
  bic x4, x22, x28, ror #57
  eor x26, x25, x23, ror #37
  bic x23, x2, x7, ror #31
  bic x24, x3, x25, ror #2
  eor x25, x22, x24, ror #15
  eor x23, x13, x23, ror #16
  bic x28, x28, x8, ror #61
  eor x22, x3, x28, ror #42
  eor x28, x8, x4, ror #10
  bic x8, x20, x21, ror #47
  bic x4, x21, x2, ror #55
  bic x24, x13, x20, ror #42
  bic x13, x7, x13, ror #17
  eor x3, x7, x4, ror #42
  eor x8, x2, x8, ror #26
  eor x4, x20, x13, ror #5
  eor x24, x21, x24, ror #39
Lfastpq_keccak_absorb_neon_second:
  eor x20, x30, x16, ror #8
  eor x13, x14, x10, ror #37
  eor x7, x5, x26, ror #5
  eor x21, x9, x3, ror #2
  eor x21, x21, x19, ror #7
  str x15, [sp]
  eor x2, x8, x0, ror #28
  eor x13, x13, x1, ror #8
  eor x13, x13, x24, ror #24
  eor x20, x20, x23, ror #35
  eor x2, x11, x2, ror #35
  eor x7, x7, x12, ror #34
  eor x13, x13, x25, ror #52
  eor x15, x15, x20, ror #48
  eor x20, x2, x29, ror #37
  eor x2, x21, x28, ror #62
  eor x21, x7, x17, ror #18
  eor x15, x15, x22, ror #23
  eor x7, x20, x6, ror #1
  eor x20, x15, x13, ror #21
  eor x21, x21, x4, ror #41
  eor x15, x15, x7, ror #63
  eor x2, x2, x27, ror #46
  eor x7, x7, x21, ror #19
  eor x14, x7, x14, ror #20
  eor x9, x15, x9
  eor x10, x7, x10, ror #57
  eor x13, x2, x13, ror #19
  eor x4, x20, x4, ror #62
  eor x1, x7, x1, ror #28
  eor x25, x7, x25, ror #8
  eor x3, x15, x3, ror #2
  eor x24, x7, x24, ror #44
  eor x7, x2, x21, ror #21
  eor x21, x20, x26, ror #26
  eor x2, x13, x8, ror #35
  eor x26, x13, x6, ror #1
  eor x30, x7, x30, ror #49
  eor x0, x13, x0, ror #63
  eor x8, x15, x27, ror #46
  eor x6, x20, x5, ror #21
  eor x27, x15, x28, ror #62
  eor x5, x13, x29, ror #37
  eor x13, x13, x11
  eor x11, x7, x16, ror #57
  eor x28, x20, x17, ror #39
  eor x16, x15, x19, ror #7
  bic x15, x4, x14, ror #6
  bic x17, x26, x16, ror #10
  bic x19, x16, x11, ror #46
  eor x17, x11, x17, ror #8
  eor x19, x4, x19, ror #63
  bic x29, x30, x28, ror #42
  eor x15, x26, x15, ror #11
  eor x29, x24, x29, ror #22
  bic x4, x11, x4, ror #19
  bic x11, x14, x26, ror #47
  orn x26, x13, x24, ror #20
  eor x12, x20, x12, ror #55
  eor x20, x14, x4, ror #39
  bic x14, x27, x30, ror #56
  bic x4, x28, x24
  eor x16, x16, x11, ror #7
  bic x24, x10, x2, ror #38
  bic x11, x12, x10, ror #6
  eon x26, x26, x27, ror #50
  bic x27, x13, x27, ror #50
  eor x22, x7, x22, ror #24
  eor x4, x13, x4, ror #20
  eor x13, x2, x11, ror #20
  eor x28, x28, x14, ror #30
  bic x11, x9, x22, ror #34
  eor x14, x9, x24, ror #17
  eor x24, x7, x23, ror #20
  bic x23, x8, x24, ror #47
  eor x11, x12, x11, ror #53
  bic x9, x2, x9, ror #9
  bic x2, x22, x12, ror #41
  eor x27, x27, x30, ror #42
  eor x12, x10, x2, ror #17
  ldr x2, [sp, #8]
  eor x10, x22, x9, ror #21
  ldr x30, [x2, #16]
  eor x9, x6, x23, ror #24
  eor x30, x4, x30
  bic x22, x25, x5, ror #25
  ldr x4, [sp]
  eor x23, x7, x4, ror #1
  bic x4, x24, x6, ror #57
  eor x7, x8, x22, ror #37
  bic x22, x23, x21, ror #31
  bic x8, x5, x8, ror #2
  eor x8, x24, x8, ror #15
  eor x22, x1, x22, ror #16
  bic x6, x6, x25, ror #61
  eor x6, x5, x6, ror #42
  eor x5, x25, x4, ror #10
  bic x25, x0, x3, ror #47
  bic x24, x3, x23, ror #55
  bic x4, x1, x0, ror #42
  bic x1, x21, x1, ror #17
  eor x21, x21, x24, ror #42
  eor x25, x23, x25, ror #26
  eor x23, x0, x1, ror #5
  eor x24, x3, x4, ror #39
  ldr x3, [x2, #24]
  add x2, x2, #32
  str x2, [sp, #8]
  cbnz x3, Lfastpq_keccak_absorb_neon_first
  ldp x3, x4, [sp, #48]
  ldp x0, x2, [sp, #16]
  sub x3, x3, #1
  str x3, [sp, #48]
  cbnz x3, Lfastpq_keccak_absorb_neon_block
  ror x29, x29, #20
  ror x28, x28, #20
  ror x25, x25, #35
  ror x24, x24, #44
  ror x23, x23, #61
  ror x22, x22, #19
  stp x30, x29, [x0]
  ror x21, x21, #2
  ror x20, x20, #63
  ror x19, x19, #57
  stp x28, x27, [x0, #16]
  ror x17, x17, #38
  ror x16, x16, #56
  ror x15, x15, #46
  stp x26, x25, [x0, #32]
  ror x14, x14, #37
  ror x13, x13, #28
  ror x12, x12, #54
  stp x24, x23, [x0, #48]
  ror x11, x11, #48
  ror x10, x10, #7
  ror x9, x9, #1
  stp x22, x21, [x0, #64]
  ror x8, x8, #8
  ror x7, x7, #25
  ror x6, x6, #23
  stp x20, x19, [x0, #80]
  ror x5, x5, #62
  stp x17, x16, [x0, #96]
  stp x15, x14, [x0, #112]
  stp x13, x12, [x0, #128]
  stp x11, x10, [x0, #144]
  stp x9, x8, [x0, #160]
  stp x7, x6, [x0, #176]
  str x5, [x0, #192]
  str xzr, [sp]
  add sp, sp, #96
  .cfi_def_cfa 31, 96
  ldp x19, x20, [sp, #0]
  ldp x21, x22, [sp, #16]
  ldp x23, x24, [sp, #32]
  ldp x25, x26, [sp, #48]
  ldp x27, x28, [sp, #64]
  ldp x29, x30, [sp, #80]
  add sp, sp, #96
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
  ret
FASTP_END fastpq_keccak_absorb_neon

FASTP_TEXT fastpq_keccak_one136_neon
/* Adds x2 blocks of 136 bytes at x1 to the 25 words at x0, permuting after each. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_one136_neon
  movz x3, #136
  b fastpq_keccak_absorb_neon
FASTP_END fastpq_keccak_one136_neon

FASTP_TEXT fastpq_keccak_one168_neon
/* Adds x2 blocks of 168 bytes at x1 to the 25 words at x0, permuting after each. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_one168_neon
  movz x3, #168
  b fastpq_keccak_absorb_neon
FASTP_END fastpq_keccak_one168_neon

FASTP_TEXT fastpq_keccak_run3_neon
/* run3 of c/machine.h. Slot 0 is the first 25 words at x0, the other two are interleaved word by word in 50 words from x0 + 416 on. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_run3_neon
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
  sub sp, sp, #96
  .cfi_def_cfa 31, 256
  stp x4, x5, [sp, #48]
  ldp x30, x29, [x0]
  ldp x28, x27, [x0, #16]
  ldp x26, x25, [x0, #32]
  ldp x24, x23, [x0, #48]
  ldp x22, x21, [x0, #64]
  ldp x20, x19, [x0, #80]
  ldp x17, x16, [x0, #96]
  ldp x15, x14, [x0, #112]
  ldp x13, x12, [x0, #128]
  ldp x11, x10, [x0, #144]
  ldp x9, x8, [x0, #160]
  ldp x7, x6, [x0, #176]
  ldr x5, [x0, #192]
  ror x29, x29, #44
  stp x0, x1, [sp, #16]
  stp x2, x3, [sp, #32]
  ror x28, x28, #44
  ror x25, x25, #29
  ldp q31, q30, [x0, #416]
  ldp q29, q28, [x0, #448]
  ror x24, x24, #20
  ror x23, x23, #3
  ldp q27, q26, [x0, #480]
  ldp q25, q24, [x0, #512]
  ror x22, x22, #45
  ror x21, x21, #62
  ldp q23, q22, [x0, #544]
  ldp q21, q20, [x0, #576]
  ror x20, x20, #1
  ror x19, x19, #7
  ldp q19, q18, [x0, #608]
  ldp q17, q16, [x0, #640]
  ror x17, x17, #26
  ror x16, x16, #8
  ldp q15, q14, [x0, #672]
  ldp q13, q12, [x0, #704]
  ror x15, x15, #18
  ror x14, x14, #27
  ldp q11, q10, [x0, #736]
  ldp q9, q8, [x0, #768]
  ror x13, x13, #36
  ror x12, x12, #10
  ldr q7, [x0, #800]
  ror x11, x11, #16
  ror x10, x10, #57
  ror x9, x9, #63
  ror x8, x8, #56
  ror x7, x7, #39
  ror x6, x6, #41
  ror x5, x5, #2
Lfastpq_keccak_run3_neon_block:
  ldp x2, x3, [sp, #32]
  FASTP_ADR x4, Lkeccak_neon_rounds11
  str x4, [sp, #8]
  add x0, x2, #136
  add x1, x3, #136
  ldp d0, d1, [x3]
  stp x0, x1, [sp, #32]
  ldp x0, x1, [x2]
  eor v31.16b, v31.16b, v0.16b
  eor v30.16b, v30.16b, v1.16b
  ldp d0, d1, [x3, #16]
  eor x30, x30, x0
  eor x29, x29, x1, ror #44
  ldp x0, x1, [x2, #16]
  eor v29.16b, v29.16b, v0.16b
  eor v28.16b, v28.16b, v1.16b
  ldp d0, d1, [x3, #32]
  eor x28, x28, x0, ror #44
  eor x27, x27, x1
  ldp x0, x1, [x2, #32]
  eor v27.16b, v27.16b, v0.16b
  eor v26.16b, v26.16b, v1.16b
  ldp d0, d1, [x3, #48]
  eor x26, x26, x0
  eor x25, x25, x1, ror #29
  ldp x0, x1, [x2, #48]
  eor v25.16b, v25.16b, v0.16b
  eor v24.16b, v24.16b, v1.16b
  ldp d0, d1, [x3, #64]
  eor x24, x24, x0, ror #20
  eor x23, x23, x1, ror #3
  ldp x0, x1, [x2, #64]
  eor v23.16b, v23.16b, v0.16b
  eor v22.16b, v22.16b, v1.16b
  ldp d0, d1, [x3, #80]
  eor x22, x22, x0, ror #45
  eor x21, x21, x1, ror #62
  ldp x0, x1, [x2, #80]
  eor v21.16b, v21.16b, v0.16b
  eor v20.16b, v20.16b, v1.16b
  ldp d0, d1, [x3, #96]
  eor x20, x20, x0, ror #1
  eor x19, x19, x1, ror #7
  ldp x0, x1, [x2, #96]
  eor v19.16b, v19.16b, v0.16b
  eor v18.16b, v18.16b, v1.16b
  ldp d0, d1, [x3, #112]
  eor x17, x17, x0, ror #26
  eor x16, x16, x1, ror #8
  ldp x0, x1, [x2, #112]
  eor v17.16b, v17.16b, v0.16b
  ldr d0, [x3, #128]
  eor v16.16b, v16.16b, v1.16b
  eor x15, x15, x0, ror #18
  ldr x0, [x2, #128]
  eor x14, x14, x1, ror #27
  eor v15.16b, v15.16b, v0.16b
  eor x13, x13, x0, ror #36
  .p2align 6
Lfastpq_keccak_run3_neon_first:
  eor x4, x28, x12, ror #34
  eor v0.16b, v24.16b, v29.16b
  eor v2.16b, v18.16b, v28.16b
  eor v1.16b, v27.16b, v17.16b
  eor v5.16b, v21.16b, v11.16b
  eor x4, x4, x23, ror #41
  eor v3.16b, v0.16b, v19.16b
  eor v6.16b, v1.16b, v22.16b
  eor v2.16b, v2.16b, v8.16b
  eor v0.16b, v5.16b, v16.16b
  eor v3.16b, v3.16b, v14.16b
  eor v5.16b, v3.16b, v9.16b
  eor v1.16b, v2.16b, v13.16b
  eor v2.16b, v6.16b, v12.16b
  eor v3.16b, v0.16b, v31.16b
  eor x3, x24, x19, ror #13
  eor v4.16b, v2.16b, v7.16b
  eor v2.16b, v15.16b, v30.16b
  eor x2, x15, x10, ror #25
  eor v6.16b, v2.16b, v20.16b
  add v2.2d, v4.2d, v4.2d
  add v0.2d, v5.2d, v5.2d
  eor v1.16b, v1.16b, v23.16b
  eor x0, x25, x9, ror #30
  eor x1, x16, x11, ror #56
  eor x4, x4, x7, ror #5
  eor x2, x2, x21, ror #20
  eor x0, x0, x14, ror #2
  eor x0, x30, x0, ror #35
  eor v3.16b, v3.16b, v26.16b
  eor x4, x4, x17, ror #18
  eor x3, x3, x13, ror #48
  eor v6.16b, v6.16b, v25.16b
  sri v2.2d, v4.2d, #63
  eor x1, x1, x22, ror #27
  sri v0.2d, v5.2d, #63
  eor v0.16b, v3.16b, v0.16b
  eor v6.16b, v6.16b, v10.16b
  eor x1, x1, x6, ror #31
  eor v2.16b, v5.16b, v2.16b
  add v5.2d, v6.2d, v6.2d
  str x26, [sp]
  eor x26, x26, x2, ror #46
  eor x2, x3, x8, ror #28
  sri v5.2d, v6.2d, #63
  eor v4.16b, v4.16b, v5.16b
  add v5.2d, v1.2d, v1.2d
  sri v5.2d, v1.2d, #63
  eor x2, x2, x29, ror #40
  eor v6.16b, v6.16b, v5.16b
  eor x26, x26, x5, ror #62
  eor v5.16b, v0.16b, v25.16b
  add v25.2d, v3.2d, v3.2d
  eor v9.16b, v6.16b, v9.16b
  sri v25.2d, v3.2d, #63
  eor x3, x26, x2, ror #43
  eor x1, x27, x1, ror #56
  eor x2, x1, x2, ror #45
  eor v25.16b, v1.16b, v25.16b
  eor v3.16b, v25.16b, v7.16b
  eor x0, x0, x20, ror #63
  eor x26, x26, x4, ror #21
  eor x1, x1, x0, ror #63
  eor v7.16b, v0.16b, v20.16b
  eor v20.16b, v2.16b, v13.16b
  eor v13.16b, v4.16b, v16.16b
  eor x6, x26, x6, ror #24
  eor x20, x3, x20, ror #63
  eor v28.16b, v2.16b, v28.16b
  eor v23.16b, v2.16b, v23.16b
  eor x16, x26, x16, ror #57
  shl v1.2d, v5.2d, #44
  shl v16.2d, v13.2d, #41
  eor v14.16b, v6.16b, v14.16b
  sri v16.2d, v13.2d, #23
  eor v13.16b, v25.16b, v22.16b
  eor x0, x0, x4, ror #19
  eor x11, x26, x11, ror #49
  eor x9, x3, x9, ror #1
  sri v1.2d, v5.2d, #20
  eor v12.16b, v25.16b, v12.16b
  eor x4, x0, x8, ror #8
  shl v22.2d, v12.2d, #8
  shl v5.2d, v9.2d, #61
  sri v5.2d, v9.2d, #3
  eor v9.16b, v2.16b, v8.16b
  eor v8.16b, v6.16b, v19.16b
  eor x8, x3, x14, ror #37
  eor x17, x2, x17, ror #39
  eor x14, x1, x5, ror #62
  eor x5, x0, x19, ror #57
  eor x24, x0, x24, ror #44
  eor x19, x2, x23, ror #62
  shl v19.2d, v8.2d, #43
  eor x12, x2, x12, ror #55
  eor v2.16b, v2.16b, v18.16b
  eor x23, x2, x7, ror #26
  eor v18.16b, v4.16b, v11.16b
  sri v22.2d, v12.2d, #56
  eor x2, x2, x28, ror #21
  eor x28, x26, x27, ror #1
  eor v31.16b, v4.16b, v31.16b
  eor v12.16b, v0.16b, v10.16b
  eor x30, x3, x30
  eor v11.16b, v4.16b, v26.16b
  eor v21.16b, v4.16b, v21.16b
  shl v4.2d, v20.2d, #21
  bic x27, x30, x14, ror #50
  sri v4.2d, v20.2d, #43
  eor x7, x0, x29, ror #20
  eor x13, x0, x13, ror #28
  bic x29, x28, x23, ror #31
  eor x0, x26, x22, ror #20
  sri v19.2d, v8.2d, #21
  eor v8.16b, v6.16b, v29.16b
  eor v29.16b, v0.16b, v15.16b
  orn x26, x30, x24, ror #20
  eor x22, x13, x29, ror #16
  eor x27, x27, x11, ror #42
  eor v6.16b, v6.16b, v24.16b
  shl v26.2d, v3.2d, #14
  sri v26.2d, v3.2d, #50
  eor v3.16b, v25.16b, v27.16b
  eor x3, x3, x25, ror #35
  eon x26, x26, x14, ror #50
  bic x25, x17, x24
  shl v24.2d, v21.2d, #3
  bic v27.16b, v1.16b, v31.16b
  bic x29, x11, x17, ror #42
  eor v15.16b, v0.16b, v30.16b
  shl v20.2d, v28.2d, #28
  sri v20.2d, v28.2d, #36
  sri v24.2d, v21.2d, #61
  shl v0.2d, v13.2d, #20
  eor v27.16b, v26.16b, v27.16b
  bic v30.16b, v4.16b, v19.16b
  sri v0.2d, v13.2d, #44
  shl v10.2d, v2.2d, #25
  bic v28.16b, v31.16b, v26.16b
  eor x30, x30, x25, ror #20
  bic x11, x14, x11, ror #56
  eor v30.16b, v1.16b, v30.16b
  eor x29, x24, x29, ror #22
  bic v13.16b, v19.16b, v1.16b
  eor x21, x1, x21, ror #2
  shl v21.2d, v15.2d, #1
  bic v26.16b, v26.16b, v4.16b
  eor x10, x1, x10, ror #7
  eor v31.16b, v31.16b, v13.16b
  shl v1.2d, v6.2d, #6
  bic x25, x20, x21, ror #47
  sri v1.2d, v6.2d, #58
  shl v6.2d, v29.2d, #45
  ldr x14, [sp]
  sri v6.2d, v29.2d, #19
  eor v29.16b, v19.16b, v26.16b
  sri v10.2d, v2.2d, #39
  eor x25, x28, x25, ror #26
  bic v26.16b, v24.16b, v0.16b
  bic x24, x13, x20, ror #42
  eor v26.16b, v20.16b, v26.16b
  sri v21.2d, v15.2d, #63
  bic x13, x23, x13, ror #17
  eor x24, x21, x24, ror #39
  shl v13.2d, v18.2d, #18
  eor v17.16b, v25.16b, v17.16b
  bic x21, x21, x28, ror #55
  eor x28, x17, x11, ror #30
  shl v2.2d, v23.2d, #55
  eor x11, x1, x14
  bic x14, x3, x11, ror #9
  sri v13.2d, v18.2d, #46
  sri v2.2d, v23.2d, #9
  eor x1, x1, x15, ror #46
  bic v25.16b, v6.16b, v24.16b
  eor x21, x23, x21, ror #42
  eor x23, x20, x13, ror #5
  shl v15.2d, v14.2d, #15
  bic x15, x7, x9, ror #47
  eor v28.16b, v4.16b, v28.16b
  sri v15.2d, v14.2d, #49
  bic v4.16b, v20.16b, v5.16b
  bic v18.16b, v21.16b, v13.16b
  shl v14.2d, v12.2d, #2
  eor v18.16b, v22.16b, v18.16b
  bic x13, x10, x16, ror #46
  bic x17, x16, x19, ror #19
  bic v19.16b, v13.16b, v22.16b
  eor v23.16b, v6.16b, v4.16b
  eor x20, x7, x17, ror #39
  shl v4.2d, v8.2d, #62
  eor v25.16b, v0.16b, v25.16b
  bic x17, x9, x10, ror #10
  sri v4.2d, v8.2d, #2
  eor x17, x16, x17, ror #8
  eor x16, x10, x15, ror #7
  bic v22.16b, v22.16b, v10.16b
  bic v8.16b, v5.16b, v6.16b
  bic x15, x19, x7, ror #6
  sri v14.2d, v12.2d, #62
  eor x10, x6, x14, ror #21
  shl v6.2d, v17.2d, #39
  eor v24.16b, v24.16b, v8.16b
  shl v12.2d, v11.2d, #36
  bic v8.16b, v0.16b, v20.16b
  sri v6.2d, v17.2d, #25
  eor v20.16b, v1.16b, v22.16b
  bic x7, x6, x12, ror #41
  bic v0.16b, v10.16b, v1.16b
  eor v22.16b, v5.16b, v8.16b
  bic x14, x5, x3, ror #38
  shl v5.2d, v7.2d, #10
  eor x15, x9, x15, ror #11
  bic v8.16b, v6.16b, v2.16b
  eor x14, x11, x14, ror #17
  sri v12.2d, v11.2d, #28
  bic v17.16b, v4.16b, v14.16b
  ldr x9, [sp, #8]
  eor x19, x19, x13, ror #63
  bic x11, x11, x6, ror #34
  bic v1.16b, v1.16b, v21.16b
  bic x13, x12, x5, ror #6
  eor v21.16b, v21.16b, v0.16b
  shl v0.2d, v9.2d, #56
  eor v11.16b, v4.16b, v8.16b
  bic x6, x2, x4, ror #61
  sri v5.2d, v7.2d, #54
  sri v0.2d, v9.2d, #8
  bic v9.16b, v15.16b, v5.16b
  eor v8.16b, v16.16b, v17.16b
  eor v17.16b, v13.16b, v1.16b
  bic v7.16b, v2.16b, v4.16b
  eor x11, x12, x11, ror #53
  bic v1.16b, v16.16b, v6.16b
  eor x6, x8, x6, ror #42
  bic v4.16b, v14.16b, v16.16b
  eor x12, x5, x7, ror #17
  bic x5, x8, x1, ror #2
  bic x8, x4, x8, ror #25
  shl v16.2d, v3.2d, #27
  eor x7, x1, x8, ror #37
  eor v19.16b, v10.16b, v19.16b
  eor x8, x0, x5, ror #15
  eor x13, x3, x13, ror #20
  bic x5, x0, x2, ror #57
  eor v7.16b, v14.16b, v7.16b
  eor v10.16b, v2.16b, v1.16b
  sri v16.2d, v3.2d, #37
  bic v3.16b, v0.16b, v15.16b
  bic v13.16b, v16.16b, v0.16b
  eor x5, x4, x5, ror #10
  ldr q14, [x9]
  ldr x4, [x9, #16]
  bic v2.16b, v5.16b, v12.16b
  ldr x3, [x9, #24]
  add x9, x9, #32
  str x9, [sp, #8]
  bic v1.16b, v12.16b, v16.16b
  eor v13.16b, v15.16b, v13.16b
  eor v15.16b, v12.16b, v9.16b
  eor v31.16b, v31.16b, v14.16b
  eor v12.16b, v0.16b, v1.16b
  eor v9.16b, v6.16b, v4.16b
  bic x0, x1, x0, ror #47
  eor v16.16b, v16.16b, v2.16b
  eor x9, x2, x0, ror #24
  eor x30, x30, x4
  eor v14.16b, v5.16b, v3.16b
  cbnz x3, Lfastpq_keccak_run3_neon_first
  ldp x0, x1, [sp, #16]
  ldp x4, x2, [sp, #48]
  zip2 v0.2d, v31.2d, v30.2d
  zip2 v1.2d, v29.2d, v28.2d
  zip2 v2.2d, v27.2d, v26.2d
  zip2 v3.2d, v25.2d, v24.2d
  zip2 v4.2d, v23.2d, v22.2d
  zip2 v5.2d, v21.2d, v20.2d
  add x3, x1, #1792
  add x2, x1, x2
  sub x4, x4, #1
  stp q0, q1, [x3]
  stp q2, q3, [x3, #32]
  zip2 v0.2d, v19.2d, v18.2d
  zip2 v1.2d, v17.2d, v16.2d
  stp q4, q5, [x3, #64]
  zip2 v2.2d, v15.2d, v14.2d
  zip2 v3.2d, v13.2d, v12.2d
  str x2, [sp, #24]
  zip2 v4.2d, v11.2d, v10.2d
  add x2, x1, #896
  str x4, [sp, #48]
  stp q0, q1, [x3, #96]
  stp d31, d30, [x2]
  stp d29, d28, [x2, #16]
  stp d27, d26, [x2, #32]
  stp d25, d24, [x2, #48]
  stp d23, d22, [x2, #64]
  stp d21, d20, [x2, #80]
  stp d19, d18, [x2, #96]
  stp d17, d16, [x2, #112]
  stp d15, d14, [x2, #128]
  stp d13, d12, [x2, #144]
  str d11, [x2, #160]
  stp q2, q3, [x3, #128]
  str d4, [x3, #160]
  cbz x4, Lfastpq_keccak_run3_neon_last
  ror x3, x29, #20
  ror x2, x28, #20
  stp x30, x3, [x1]
  ror x3, x25, #35
  stp x2, x27, [x1, #16]
  ror x2, x24, #44
  stp x26, x3, [x1, #32]
  ror x3, x23, #61
  stp x2, x3, [x1, #48]
  ror x2, x22, #19
  ror x3, x21, #2
  stp x2, x3, [x1, #64]
  ror x2, x20, #63
  ror x3, x19, #57
  stp x2, x3, [x1, #80]
  ror x2, x17, #38
  ror x3, x16, #56
  stp x2, x3, [x1, #96]
  ror x2, x15, #46
  ror x3, x14, #37
  stp x2, x3, [x1, #112]
  ror x2, x13, #28
  ror x3, x12, #54
  stp x2, x3, [x1, #128]
  ror x2, x11, #48
  ror x3, x10, #7
  stp x2, x3, [x1, #144]
  ror x2, x9, #1
  str x2, [x1, #160]
  b Lfastpq_keccak_run3_neon_block
Lfastpq_keccak_run3_neon_last:
  ror x29, x29, #20
  ror x28, x28, #20
  ror x25, x25, #35
  stp q31, q30, [x0, #416]
  ror x24, x24, #44
  ror x23, x23, #61
  ror x22, x22, #19
  stp x30, x29, [x1]
  ror x21, x21, #2
  ror x20, x20, #63
  ror x19, x19, #57
  stp x28, x27, [x1, #16]
  ror x17, x17, #38
  ror x16, x16, #56
  ror x15, x15, #46
  stp x26, x25, [x1, #32]
  ror x14, x14, #37
  ror x13, x13, #28
  ror x12, x12, #54
  stp x24, x23, [x1, #48]
  ror x11, x11, #48
  ror x10, x10, #7
  ror x9, x9, #1
  stp x22, x21, [x1, #64]
  ror x8, x8, #8
  ror x7, x7, #25
  ror x6, x6, #23
  stp x20, x19, [x1, #80]
  ror x5, x5, #62
  stp x17, x16, [x1, #96]
  stp x15, x14, [x1, #112]
  stp x13, x12, [x1, #128]
  stp x11, x10, [x1, #144]
  str x9, [x1, #160]
  stp q29, q28, [x0, #448]
  stp q27, q26, [x0, #480]
  stp q25, q24, [x0, #512]
  stp q23, q22, [x0, #544]
  stp q21, q20, [x0, #576]
  stp q19, q18, [x0, #608]
  stp q17, q16, [x0, #640]
  stp q15, q14, [x0, #672]
  stp q13, q12, [x0, #704]
  stp q11, q10, [x0, #736]
  stp q9, q8, [x0, #768]
  str q7, [x0, #800]
  stp x30, x29, [x0]
  stp x28, x27, [x0, #16]
  stp x26, x25, [x0, #32]
  stp x24, x23, [x0, #48]
  stp x22, x21, [x0, #64]
  stp x20, x19, [x0, #80]
  stp x17, x16, [x0, #96]
  stp x15, x14, [x0, #112]
  stp x13, x12, [x0, #128]
  stp x11, x10, [x0, #144]
  stp x9, x8, [x0, #160]
  stp x7, x6, [x0, #176]
  str x5, [x0, #192]
  str xzr, [sp]
  add sp, sp, #96
  .cfi_def_cfa 31, 160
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
FASTP_END fastpq_keccak_run3_neon

FASTP_TEXT fastpq_keccak_run4_neon
/* run4 of c/machine.h. Slots 0 and 3 are 25 words at x0 and x0 + 208, slots 1 and 2 are interleaved word by word in 50 words from x0 + 416 on. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_run4_neon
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
  sub sp, sp, #96
  .cfi_def_cfa 31, 256
  stp x4, x5, [sp, #48]
  ldp x30, x29, [x0]
  ldp x28, x27, [x0, #16]
  ldp x26, x25, [x0, #32]
  ldp x24, x23, [x0, #48]
  ldp x22, x21, [x0, #64]
  ldp x20, x19, [x0, #80]
  ldp x17, x16, [x0, #96]
  ldp x15, x14, [x0, #112]
  ldp x13, x12, [x0, #128]
  ldp x11, x10, [x0, #144]
  ldp x9, x8, [x0, #160]
  ldp x7, x6, [x0, #176]
  ldr x5, [x0, #192]
  stp x0, x1, [sp, #16]
  stp x1, x4, [sp, #64]
  add x1, x1, #2688
  ror x29, x29, #44
  stp x2, x3, [sp, #32]
  stp x1, x4, [sp, #80]
  ror x28, x28, #44
  ror x25, x25, #29
  ldp q31, q30, [x0, #416]
  ldp q29, q28, [x0, #448]
  ror x24, x24, #20
  ror x23, x23, #3
  ldp q27, q26, [x0, #480]
  ldp q25, q24, [x0, #512]
  ror x22, x22, #45
  ror x21, x21, #62
  ldp q23, q22, [x0, #544]
  ldp q21, q20, [x0, #576]
  ror x20, x20, #1
  ror x19, x19, #7
  ldp q19, q18, [x0, #608]
  ldp q17, q16, [x0, #640]
  ror x17, x17, #26
  ror x16, x16, #8
  ldp q15, q14, [x0, #672]
  ldp q13, q12, [x0, #704]
  ror x15, x15, #18
  ror x14, x14, #27
  ldp q11, q10, [x0, #736]
  ldp q9, q8, [x0, #768]
  ror x13, x13, #36
  ror x12, x12, #10
  ldr q7, [x0, #800]
  ror x11, x11, #16
  ror x10, x10, #57
  ror x9, x9, #63
  ror x8, x8, #56
  ror x7, x7, #39
  ror x6, x6, #41
  ror x5, x5, #2
Lfastpq_keccak_run4_neon_block:
  ldr x3, [sp, #40]
  FASTP_ADR x4, Lkeccak_neon_rounds12
  str x4, [sp, #8]
  ldp d0, d1, [x3]
  eor v31.16b, v31.16b, v0.16b
  eor v30.16b, v30.16b, v1.16b
  ldp d0, d1, [x3, #16]
  eor v29.16b, v29.16b, v0.16b
  eor v28.16b, v28.16b, v1.16b
  ldp d0, d1, [x3, #32]
  eor v27.16b, v27.16b, v0.16b
  eor v26.16b, v26.16b, v1.16b
  ldp d0, d1, [x3, #48]
  eor v25.16b, v25.16b, v0.16b
  eor v24.16b, v24.16b, v1.16b
  ldp d0, d1, [x3, #64]
  eor v23.16b, v23.16b, v0.16b
  eor v22.16b, v22.16b, v1.16b
  ldp d0, d1, [x3, #80]
  eor v21.16b, v21.16b, v0.16b
  eor v20.16b, v20.16b, v1.16b
  ldp d0, d1, [x3, #96]
  eor v19.16b, v19.16b, v0.16b
  eor v18.16b, v18.16b, v1.16b
  ldp d0, d1, [x3, #112]
  eor v17.16b, v17.16b, v0.16b
  ldr d0, [x3, #128]
  add x3, x3, #136
  eor v16.16b, v16.16b, v1.16b
  str x3, [sp, #40]
  eor v15.16b, v15.16b, v0.16b
Lfastpq_keccak_run4_neon_half:
  ldr x2, [sp, #88]
  cbz x2, Lfastpq_keccak_run4_neon_first
  ldr x2, [sp, #32]
  ldp x0, x1, [x2]
  eor x30, x30, x0
  eor x29, x29, x1, ror #44
  ldp x0, x1, [x2, #16]
  eor x28, x28, x0, ror #44
  eor x27, x27, x1
  ldp x0, x1, [x2, #32]
  eor x26, x26, x0
  eor x25, x25, x1, ror #29
  ldp x0, x1, [x2, #48]
  eor x24, x24, x0, ror #20
  eor x23, x23, x1, ror #3
  ldp x0, x1, [x2, #64]
  eor x22, x22, x0, ror #45
  eor x21, x21, x1, ror #62
  ldp x0, x1, [x2, #80]
  eor x20, x20, x0, ror #1
  eor x19, x19, x1, ror #7
  ldp x0, x1, [x2, #96]
  eor x17, x17, x0, ror #26
  eor x16, x16, x1, ror #8
  ldp x0, x1, [x2, #112]
  eor x15, x15, x0, ror #18
  ldr x0, [x2, #128]
  add x2, x2, #136
  eor x14, x14, x1, ror #27
  str x2, [sp, #32]
  eor x13, x13, x0, ror #36
  .p2align 6
Lfastpq_keccak_run4_neon_first:
  eor x0, x29, x8, ror #52
  eor v0.16b, v12.16b, v27.16b
  eor v1.16b, v0.16b, v7.16b
  eor x1, x0, x13, ror #8
  eor v3.16b, v29.16b, v14.16b
  eor v4.16b, v10.16b, v30.16b
  eor x4, x20, x9, ror #2
  eor x4, x30, x4, ror #63
  eor v0.16b, v18.16b, v28.16b
  eor v5.16b, v1.16b, v22.16b
  eor x4, x4, x14, ror #37
  eor v0.16b, v0.16b, v23.16b
  eor v1.16b, v0.16b, v13.16b
  str x25, [sp]
  eor x3, x1, x24, ror #24
  eor x1, x4, x25, ror #35
  eor v2.16b, v5.16b, v17.16b
  eor x2, x26, x10, ror #7
  eor v5.16b, v1.16b, v8.16b
  eor x4, x23, x12, ror #57
  eor v0.16b, v16.16b, v11.16b
  eor x0, x2, x5, ror #62
  eor v3.16b, v3.16b, v19.16b
  eor x4, x4, x17, ror #41
  eor x2, x22, x16, ror #37
  eor v1.16b, v3.16b, v24.16b
  eor x2, x2, x6, ror #4
  eor v3.16b, v1.16b, v9.16b
  add v1.2d, v2.2d, v2.2d
  eor x25, x3, x19, ror #37
  eor x0, x0, x15, ror #46
  eor x3, x0, x21, ror #2
  sri v1.2d, v2.2d, #63
  eor x0, x4, x7, ror #28
  eor x0, x0, x28, ror #23
  eor x4, x2, x11, ror #29
  eor x2, x27, x4, ror #19
  eor v4.16b, v4.16b, v15.16b
  eor x4, x3, x25, ror #19
  eor x25, x2, x25, ror #21
  eor x2, x2, x1, ror #63
  eor x1, x1, x0, ror #60
  eor x0, x3, x0, ror #62
  eor x3, x4, x14, ror #37
  eor v4.16b, v4.16b, v20.16b
  eor v6.16b, v0.16b, v26.16b
  add v0.2d, v3.2d, v3.2d
  eor x10, x2, x10, ror #7
  eor v6.16b, v6.16b, v31.16b
  eor x14, x1, x13, ror #28
  eor v1.16b, v3.16b, v1.16b
  eor x20, x4, x20, ror #63
  eor x13, x1, x19, ror #57
  eor x15, x2, x15, ror #46
  eor x22, x0, x22, ror #20
  eor x19, x25, x12, ror #55
  eor x12, x2, x26
  eor x26, x4, x30
  sri v0.2d, v3.2d, #63
  eor v4.16b, v4.16b, v25.16b
  eor v6.16b, v6.16b, v21.16b
  add v3.2d, v4.2d, v4.2d
  sri v3.2d, v4.2d, #63
  eor x30, x25, x17, ror #39
  eor v3.16b, v2.16b, v3.16b
  eor v2.16b, v6.16b, v0.16b
  eor x23, x25, x23, ror #62
  eor x7, x25, x7, ror #26
  add v0.2d, v5.2d, v5.2d
  sri v0.2d, v5.2d, #63
  eor x17, x0, x11, ror #49
  eor x24, x1, x24, ror #44
  eor v4.16b, v4.16b, v0.16b
  eor x29, x1, x29, ror #20
  eor v20.16b, v2.16b, v20.16b
  eor v25.16b, v2.16b, v25.16b
  eor v21.16b, v3.16b, v21.16b
  add v0.2d, v6.2d, v6.2d
  ldr x11, [sp]
  sri v0.2d, v6.2d, #63
  eor x9, x4, x9, ror #1
  eor x28, x25, x28, ror #21
  eor v6.16b, v2.16b, v15.16b
  eor x5, x2, x5, ror #62
  eor v31.16b, v3.16b, v31.16b
  eor x25, x4, x11, ror #35
  eor x11, x0, x16, ror #57
  bic x4, x30, x24
  eor x16, x1, x8, ror #8
  eor x27, x0, x27, ror #1
  eor v5.16b, v5.16b, v0.16b
  eor v15.16b, v1.16b, v18.16b
  eor v27.16b, v5.16b, v27.16b
  eor x21, x2, x21, ror #2
  eor v18.16b, v2.16b, v10.16b
  bic x1, x17, x30, ror #42
  orn x2, x26, x24, ror #20
  eor v0.16b, v2.16b, v30.16b
  eor x8, x26, x4, ror #20
  eor v30.16b, v1.16b, v13.16b
  eor x0, x0, x6, ror #24
  eor x24, x24, x1, ror #22
  eor v26.16b, v3.16b, v26.16b
  bic x4, x5, x17, ror #56
  shl v13.2d, v25.2d, #44
  eor v2.16b, v5.16b, v12.16b
  bic x26, x26, x5, ror #50
  bic x1, x10, x11, ror #46
  bic x6, x21, x27, ror #55
  eor v10.16b, v5.16b, v22.16b
  sri v13.2d, v25.2d, #20
  eor x4, x30, x4, ror #30
  eor x6, x7, x6, ror #42
  eor v29.16b, v4.16b, v29.16b
  eor x30, x26, x17, ror #42
  shl v25.2d, v10.2d, #20
  bic x26, x7, x14, ror #17
  eor x17, x20, x26, ror #5
  eon x5, x2, x5, ror #50
  bic x26, x27, x7, ror #31
  bic x2, x23, x29, ror #6
  sri v25.2d, v10.2d, #44
  bic x7, x14, x20, ror #42
  eor x1, x23, x1, ror #63
  eor v16.16b, v3.16b, v16.16b
  eor v17.16b, v5.16b, v17.16b
  bic x20, x20, x21, ror #47
  eor x21, x21, x7, ror #39
  eor x7, x14, x26, ror #16
  eor v12.16b, v4.16b, v9.16b
  eor x20, x27, x20, ror #26
  shl v9.2d, v17.2d, #39
  eor v22.16b, v3.16b, v11.16b
  eor x26, x9, x2, ror #11
  bic x2, x9, x10, ror #10
  shl v10.2d, v0.2d, #1
  shl v11.2d, v29.2d, #62
  eor v3.16b, v4.16b, v19.16b
  bic x23, x11, x23, ror #19
  bic x27, x25, x12, ror #9
  bic x14, x29, x9, ror #47
  bic x9, x19, x13, ror #6
  eor x2, x11, x2, ror #8
  eor x11, x0, x27, ror #21
  eor v19.16b, v1.16b, v23.16b
  shl v23.2d, v12.2d, #61
  sri v23.2d, v12.2d, #3
  eor x14, x10, x14, ror #7
  bic x10, x13, x25, ror #38
  eor v28.16b, v1.16b, v28.16b
  eor v1.16b, v1.16b, v8.16b
  shl v8.2d, v2.2d, #8
  bic x27, x12, x0, ror #34
  shl v12.2d, v1.2d, #56
  bic x0, x0, x19, ror #41
  eor x19, x19, x27, ror #53
  sri v8.2d, v2.2d, #56
  eor x23, x29, x23, ror #39
  bic x29, x15, x22, ror #47
  ldr x27, [sp, #8]
  eor x25, x25, x9, ror #20
  eor v2.16b, v4.16b, v14.16b
  bic x9, x3, x15, ror #2
  eor x9, x22, x9, ror #15
  shl v14.2d, v28.2d, #28
  sri v11.2d, v29.2d, #2
  bic x22, x22, x28, ror #57
  eor v24.16b, v4.16b, v24.16b
  shl v4.2d, v27.2d, #27
  eor x22, x16, x22, ror #10
  eor x10, x12, x10, ror #17
  sri v9.2d, v17.2d, #25
  shl v29.2d, v15.2d, #25
  eor x12, x28, x29, ror #24
  ldr x27, [x27, #16]
  sri v29.2d, v15.2d, #39
  sri v12.2d, v1.2d, #8
  eor v7.16b, v5.16b, v7.16b
  eor x0, x13, x0, ror #17
  sri v4.2d, v27.2d, #37
  bic x28, x28, x16, ror #61
  shl v17.2d, v22.2d, #18
  bic x29, x16, x3, ror #25
  eor x13, x9, x25, ror #20
  eor x16, x20, x12, ror #30
  eor x29, x15, x29, ror #37
  shl v27.2d, v3.2d, #43
  eor x8, x8, x27
  sri v10.2d, v0.2d, #63
  eor x27, x16, x10, ror #2
  sri v27.2d, v3.2d, #21
  str x20, [sp]
  eor x20, x6, x11, ror #5
  shl v1.2d, v26.2d, #36
  eor x16, x2, x4, ror #46
  sri v17.2d, v22.2d, #46
  eor x13, x13, x21, ror #36
  shl v15.2d, v6.2d, #45
  eor x28, x3, x28, ror #42
  eor x15, x27, x23, ror #28
  eor x3, x16, x17, ror #23
  eor x27, x19, x7, ror #35
  eor x16, x5, x20, ror #2
  shl v0.2d, v16.2d, #41
  shl v3.2d, v20.2d, #10
  eor x27, x30, x27, ror #48
  eor x20, x3, x29, ror #51
  sri v15.2d, v6.2d, #19
  eor x15, x8, x15, ror #35
  sri v14.2d, v28.2d, #36
  eor x20, x20, x0, ror #16
  sri v0.2d, v16.2d, #23
  eor x27, x27, x28, ror #23
  eor x3, x27, x14, ror #56
  eor x27, x3, x15, ror #63
  eor x13, x13, x1, ror #49
  eor x16, x16, x26, ror #46
  eor x13, x13, x24, ror #12
  sri v1.2d, v26.2d, #28
  shl v16.2d, v7.2d, #14
  eor x15, x15, x20, ror #37
  eor x16, x16, x22, ror #62
  shl v26.2d, v24.2d, #6
  eor x20, x16, x20, ror #39
  eor x1, x15, x1, ror #57
  eor x7, x20, x7, ror #20
  shl v6.2d, v19.2d, #55
  bic v22.16b, v10.16b, v17.16b
  eor x3, x3, x13, ror #9
  sri v16.2d, v7.2d, #50
  eor x13, x16, x13, ror #7
  sri v26.2d, v24.2d, #58
  eor x5, x27, x5
  eor x16, x20, x30, ror #1
  eor x21, x15, x21, ror #44
  eor x30, x13, x10, ror #37
  bic v5.16b, v8.16b, v29.16b
  eor x9, x15, x9, ror #8
  eor x10, x27, x6, ror #2
  shl v7.2d, v18.2d, #2
  eor x6, x20, x28, ror #24
  eor x28, x3, x2, ror #39
  shl v28.2d, v30.2d, #21
  eor x2, x27, x26, ror #46
  eor x26, x27, x22, ror #62
  sri v6.2d, v19.2d, #9
  eor x14, x20, x14, ror #57
  eor x22, x13, x8
  eor x8, x27, x11, ror #7
  bic x27, x28, x21
  sri v7.2d, v18.2d, #62
  eor x11, x3, x0, ror #55
  eor x0, x22, x27, ror #20
  eor x27, x20, x19, ror #49
  sri v28.2d, v30.2d, #43
  eor v18.16b, v8.16b, v22.16b
  sri v3.2d, v20.2d, #54
  bic v19.16b, v17.16b, v8.16b
  eor x20, x15, x25, ror #28
  orn x25, x22, x21, ror #20
  eor v20.16b, v26.16b, v5.16b
  shl v5.2d, v2.2d, #15
  eor x24, x15, x24, ror #20
  eor x12, x13, x12, ror #1
  bic v8.16b, v31.16b, v16.16b
  eor x19, x3, x17, ror #62
  bic x15, x27, x28, ror #42
  eor x4, x3, x4, ror #21
  sri v5.2d, v2.2d, #49
  shl v24.2d, v21.2d, #3
  bic x17, x26, x27, ror #56
  bic v30.16b, v28.16b, v27.16b
  bic x22, x22, x26, ror #50
  bic v22.16b, v16.16b, v28.16b
  sri v24.2d, v21.2d, #61
  eor x23, x13, x23, ror #63
  eor x3, x3, x29, ror #26
  bic v21.16b, v27.16b, v13.16b
  eor v2.16b, v31.16b, v21.16b
  bic v21.16b, v29.16b, v26.16b
  eor v19.16b, v29.16b, v19.16b
  eor x27, x22, x27, ror #42
  eor v29.16b, v27.16b, v22.16b
  eon x26, x25, x26, ror #50
  eor x29, x21, x15, ror #22
  bic x22, x10, x16, ror #55
  eor x21, x3, x22, ror #42
  bic v27.16b, v25.16b, v14.16b
  bic x15, x23, x10, ror #47
  ldr x22, [sp]
  eor v22.16b, v23.16b, v27.16b
  eor x13, x13, x22, ror #35
  bic v27.16b, v13.16b, v31.16b
  bic v31.16b, v26.16b, v10.16b
  bic v26.16b, v24.16b, v25.16b
  bic x22, x16, x3, ror #31
  eor x25, x16, x15, ror #26
  eor v26.16b, v14.16b, v26.16b
  eor v30.16b, v13.16b, v30.16b
  eor v27.16b, v16.16b, v27.16b
  bic v16.16b, v11.16b, v7.16b
  bic x3, x3, x20, ror #17
  bic x15, x19, x24, ror #6
  bic v13.16b, v14.16b, v23.16b
  bic v14.16b, v23.16b, v15.16b
  bic x16, x24, x12, ror #47
  eor x15, x12, x15, ror #11
  eor x28, x28, x17, ror #30
  eor x22, x20, x22, ror #16
  eor v23.16b, v15.16b, v13.16b
  eor v21.16b, v10.16b, v21.16b
  bic x17, x20, x23, ror #42
  bic v13.16b, v15.16b, v24.16b
  eor x16, x8, x16, ror #7
  bic x20, x14, x19, ror #19
  bic x12, x12, x8, ror #10
  eor x23, x23, x3, ror #5
  bic x3, x8, x14, ror #46
  eor x20, x24, x20, ror #39
  bic v10.16b, v5.16b, v3.16b
  eor v15.16b, v1.16b, v10.16b
  bic x8, x1, x13, ror #38
  eor x24, x10, x17, ror #39
  bic x10, x13, x5, ror #9
  bic v10.16b, v0.16b, v9.16b
  eor v25.16b, v25.16b, v13.16b
  eor v17.16b, v17.16b, v31.16b
  eor x17, x14, x12, ror #8
  eor x14, x5, x8, ror #17
  bic x12, x7, x4, ror #57
  bic x8, x5, x6, ror #34
  eor x10, x6, x10, ror #21
  eor v24.16b, v24.16b, v14.16b
  bic v13.16b, v4.16b, v12.16b
  bic x6, x6, x11, ror #41
  eor v28.16b, v28.16b, v8.16b
  eor v8.16b, v0.16b, v16.16b
  bic v14.16b, v12.16b, v5.16b
  bic v31.16b, v1.16b, v4.16b
  bic v16.16b, v7.16b, v0.16b
  eor x5, x9, x12, ror #10
  bic v0.16b, v9.16b, v6.16b
  bic x12, x11, x1, ror #6
  eor x19, x19, x3, ror #63
  eor v14.16b, v3.16b, v14.16b
  bic x3, x4, x9, ror #61
  bic v3.16b, v3.16b, v1.16b
  eor v13.16b, v5.16b, v13.16b
  eor x13, x13, x12, ror #20
  eor x12, x1, x6, ror #17
  ldr x1, [sp, #8]
  eor x11, x11, x8, ror #53
  eor x6, x30, x3, ror #42
  eor v12.16b, v12.16b, v31.16b
  bic v1.16b, v6.16b, v11.16b
  bic x3, x9, x30, ror #25
  bic x9, x2, x7, ror #47
  bic x30, x30, x2, ror #2
  eor x8, x7, x30, ror #15
  ldr x7, [x1, #24]
  ldr q5, [x1]
  eor x9, x4, x9, ror #24
  eor v31.16b, v2.16b, v5.16b
  ldr x4, [x1, #40]
  add x1, x1, #48
  str x1, [sp, #8]
  eor v11.16b, v11.16b, v0.16b
  eor v9.16b, v9.16b, v16.16b
  eor v16.16b, v4.16b, v3.16b
  eor v7.16b, v7.16b, v1.16b
  eor x30, x0, x7
  eor x7, x2, x3, ror #37
  eor v10.16b, v6.16b, v10.16b
  cbnz x4, Lfastpq_keccak_run4_neon_first
  ldp x1, x4, [sp, #64]
  ldr x0, [sp, #56]
  sub x4, x4, #1
  add x0, x1, x0
  stp x0, x4, [sp, #64]
  cbz x4, Lfastpq_keccak_run4_neon_done
  ror x3, x29, #20
  ror x2, x28, #20
  stp x30, x3, [x1]
  ror x3, x25, #35
  stp x2, x27, [x1, #16]
  ror x2, x24, #44
  stp x26, x3, [x1, #32]
  ror x3, x23, #61
  stp x2, x3, [x1, #48]
  ror x2, x22, #19
  ror x3, x21, #2
  stp x2, x3, [x1, #64]
  ror x2, x20, #63
  ror x3, x19, #57
  stp x2, x3, [x1, #80]
  ror x2, x17, #38
  ror x3, x16, #56
  stp x2, x3, [x1, #96]
  ror x2, x15, #46
  ror x3, x14, #37
  stp x2, x3, [x1, #112]
  ror x2, x13, #28
  ror x3, x12, #54
  stp x2, x3, [x1, #128]
  ror x2, x11, #48
  ror x3, x10, #7
  stp x2, x3, [x1, #144]
  ror x2, x9, #1
  str x2, [x1, #160]
Lfastpq_keccak_run4_neon_next:
  ldr x4, [sp, #8]
  ldur x4, [x4, #-16]
  cbnz x4, Lfastpq_keccak_run4_neon_half
/* The pair has finished a block. */
  ldr x1, [sp, #24]
  ldr x0, [sp, #56]
  zip2 v0.2d, v31.2d, v30.2d
  zip2 v1.2d, v29.2d, v28.2d
  zip2 v2.2d, v27.2d, v26.2d
  zip2 v3.2d, v25.2d, v24.2d
  zip2 v4.2d, v23.2d, v22.2d
  zip2 v5.2d, v21.2d, v20.2d
  add x3, x1, #1792
  add x2, x1, #896
  add x1, x1, x0
  ldr x4, [sp, #72]
  stp q0, q1, [x3]
  stp q2, q3, [x3, #32]
  zip2 v0.2d, v19.2d, v18.2d
  zip2 v1.2d, v17.2d, v16.2d
  stp q4, q5, [x3, #64]
  zip2 v2.2d, v15.2d, v14.2d
  zip2 v3.2d, v13.2d, v12.2d
  str x1, [sp, #24]
  zip2 v4.2d, v11.2d, v10.2d
  stp d31, d30, [x2]
  stp d29, d28, [x2, #16]
  stp d27, d26, [x2, #32]
  stp d25, d24, [x2, #48]
  stp d23, d22, [x2, #64]
  stp d21, d20, [x2, #80]
  stp d19, d18, [x2, #96]
  stp d17, d16, [x2, #112]
  stp d15, d14, [x2, #128]
  stp d13, d12, [x2, #144]
  str d11, [x2, #160]
  stp q0, q1, [x3, #96]
  stp q2, q3, [x3, #128]
  str d4, [x3, #160]
  cbnz x4, Lfastpq_keccak_run4_neon_block
  ldr x0, [sp, #16]
  stp q31, q30, [x0, #208]
  stp q29, q28, [x0, #240]
  stp q27, q26, [x0, #272]
  stp q25, q24, [x0, #304]
  stp q23, q22, [x0, #336]
  stp q21, q20, [x0, #368]
  stp q19, q18, [x0, #400]
  stp q17, q16, [x0, #432]
  stp q15, q14, [x0, #464]
  stp q13, q12, [x0, #496]
  stp q11, q10, [x0, #528]
  stp q9, q8, [x0, #560]
  str q7, [x0, #592]
  b Lfastpq_keccak_run4_neon_end
Lfastpq_keccak_run4_neon_done:
/* The slot in general registers has finished its blocks. After slot 0, which has input, comes slot 3. */
  ror x29, x29, #20
  ror x28, x28, #20
  ldr x0, [sp, #16]
  ror x25, x25, #35
  ror x24, x24, #44
  ror x23, x23, #61
  ror x22, x22, #19
  stp x30, x29, [x1]
  ror x21, x21, #2
  ror x20, x20, #63
  ror x19, x19, #57
  stp x28, x27, [x1, #16]
  ror x17, x17, #38
  ror x16, x16, #56
  ror x15, x15, #46
  stp x26, x25, [x1, #32]
  ror x14, x14, #37
  ror x13, x13, #28
  ror x12, x12, #54
  stp x24, x23, [x1, #48]
  ror x11, x11, #48
  ror x10, x10, #7
  ror x9, x9, #1
  stp x22, x21, [x1, #64]
  ror x8, x8, #8
  ror x7, x7, #25
  ror x6, x6, #23
  stp x20, x19, [x1, #80]
  ror x5, x5, #62
  stp x17, x16, [x1, #96]
  stp x15, x14, [x1, #112]
  stp x13, x12, [x1, #128]
  stp x11, x10, [x1, #144]
  str x9, [x1, #160]
  ldp x1, x4, [sp, #80]
  stp x30, x29, [x0]
  stp x28, x27, [x0, #16]
  stp x26, x25, [x0, #32]
  stp x24, x23, [x0, #48]
  stp x22, x21, [x0, #64]
  stp x20, x19, [x0, #80]
  stp x17, x16, [x0, #96]
  stp x15, x14, [x0, #112]
  stp x13, x12, [x0, #128]
  stp x11, x10, [x0, #144]
  stp x9, x8, [x0, #160]
  stp x7, x6, [x0, #176]
  str x5, [x0, #192]
  cbz x4, Lfastpq_keccak_run4_neon_next
  add x0, x0, #208
  str xzr, [sp, #88]
  stp x1, x4, [sp, #64]
  ldp x30, x29, [x0]
  ldp x28, x27, [x0, #16]
  ldp x26, x25, [x0, #32]
  ldp x24, x23, [x0, #48]
  ldp x22, x21, [x0, #64]
  ldp x20, x19, [x0, #80]
  ldp x17, x16, [x0, #96]
  ldp x15, x14, [x0, #112]
  ldp x13, x12, [x0, #128]
  ldp x11, x10, [x0, #144]
  ldp x9, x8, [x0, #160]
  ldp x7, x6, [x0, #176]
  ldr x5, [x0, #192]
  str x0, [sp, #16]
  ror x29, x29, #44
  ror x28, x28, #44
  ror x25, x25, #29
  ror x24, x24, #20
  ror x23, x23, #3
  ror x22, x22, #45
  ror x21, x21, #62
  ror x20, x20, #1
  ror x19, x19, #7
  ror x17, x17, #26
  ror x16, x16, #8
  ror x15, x15, #18
  ror x14, x14, #27
  ror x13, x13, #36
  ror x12, x12, #10
  ror x11, x11, #16
  ror x10, x10, #57
  ror x9, x9, #63
  ror x8, x8, #56
  ror x7, x7, #39
  ror x6, x6, #41
  ror x5, x5, #2
  b Lfastpq_keccak_run4_neon_next
Lfastpq_keccak_run4_neon_end:
  str xzr, [sp]
  add sp, sp, #96
  .cfi_def_cfa 31, 160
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
FASTP_END fastpq_keccak_run4_neon

FASTP_RODATA keccak_neon
  .p2align 6, 0
Lkeccak_neon_rounds01:
  .quad 0x1, 0x1, 0x8082, 0x1, 0x800000000000808a, 0x1, 0x8000000080008000, 0x1
  .quad 0x808b, 0x1, 0x80000001, 0x1, 0x8000000080008081, 0x1, 0x8000000000008009, 0x1
  .quad 0x8a, 0x1, 0x88, 0x1, 0x80008009, 0x1, 0x8000000a, 0x1
  .quad 0x8000808b, 0x1, 0x800000000000008b, 0x1, 0x8000000000008089, 0x1, 0x8000000000008003, 0x1
  .quad 0x8000000000008002, 0x1, 0x8000000000000080, 0x1, 0x800a, 0x1, 0x800000008000000a, 0x1
  .quad 0x8000000080008081, 0x1, 0x8000000000008080, 0x1, 0x80000001, 0x1, 0x8000000080008008, 0x0
  .p2align 6, 0
Lkeccak_neon_rounds11:
  .quad 0x1, 0x1, 0x1, 0x1, 0x8082, 0x8082, 0x8082, 0x1
  .quad 0x800000000000808a, 0x800000000000808a, 0x800000000000808a, 0x1, 0x8000000080008000, 0x8000000080008000, 0x8000000080008000, 0x1
  .quad 0x808b, 0x808b, 0x808b, 0x1, 0x80000001, 0x80000001, 0x80000001, 0x1
  .quad 0x8000000080008081, 0x8000000080008081, 0x8000000080008081, 0x1, 0x8000000000008009, 0x8000000000008009, 0x8000000000008009, 0x1
  .quad 0x8a, 0x8a, 0x8a, 0x1, 0x88, 0x88, 0x88, 0x1
  .quad 0x80008009, 0x80008009, 0x80008009, 0x1, 0x8000000a, 0x8000000a, 0x8000000a, 0x1
  .quad 0x8000808b, 0x8000808b, 0x8000808b, 0x1, 0x800000000000008b, 0x800000000000008b, 0x800000000000008b, 0x1
  .quad 0x8000000000008089, 0x8000000000008089, 0x8000000000008089, 0x1, 0x8000000000008003, 0x8000000000008003, 0x8000000000008003, 0x1
  .quad 0x8000000000008002, 0x8000000000008002, 0x8000000000008002, 0x1, 0x8000000000000080, 0x8000000000000080, 0x8000000000000080, 0x1
  .quad 0x800a, 0x800a, 0x800a, 0x1, 0x800000008000000a, 0x800000008000000a, 0x800000008000000a, 0x1
  .quad 0x8000000080008081, 0x8000000080008081, 0x8000000080008081, 0x1, 0x8000000000008080, 0x8000000000008080, 0x8000000000008080, 0x1
  .quad 0x80000001, 0x80000001, 0x80000001, 0x1, 0x8000000080008008, 0x8000000080008008, 0x8000000080008008, 0x0
  .p2align 6, 0
Lkeccak_neon_rounds12:
  .quad 0x1, 0x1, 0x1, 0x8082, 0x1, 0x1, 0x8082, 0x8082
  .quad 0x800000000000808a, 0x8000000080008000, 0x1, 0x1, 0x800000000000808a, 0x800000000000808a, 0x808b, 0x80000001
  .quad 0x1, 0x1, 0x8000000080008000, 0x8000000080008000, 0x8000000080008081, 0x8000000000008009, 0x1, 0x1
  .quad 0x808b, 0x808b, 0x8a, 0x88, 0x1, 0x1, 0x80000001, 0x80000001
  .quad 0x80008009, 0x8000000a, 0x1, 0x1, 0x8000000080008081, 0x8000000080008081, 0x8000808b, 0x800000000000008b
  .quad 0x1, 0x1, 0x8000000000008009, 0x8000000000008009, 0x8000000000008089, 0x8000000000008003, 0x1, 0x1
  .quad 0x8a, 0x8a, 0x8000000000008002, 0x8000000000000080, 0x1, 0x1, 0x88, 0x88
  .quad 0x800a, 0x800000008000000a, 0x1, 0x1, 0x80008009, 0x80008009, 0x8000000080008081, 0x8000000000008080
  .quad 0x1, 0x1, 0x8000000a, 0x8000000a, 0x80000001, 0x8000000080008008, 0x1, 0x0
  .quad 0x8000808b, 0x8000808b, 0x1, 0x8082, 0x1, 0x1, 0x800000000000008b, 0x800000000000008b
  .quad 0x800000000000808a, 0x8000000080008000, 0x1, 0x1, 0x8000000000008089, 0x8000000000008089, 0x808b, 0x80000001
  .quad 0x1, 0x1, 0x8000000000008003, 0x8000000000008003, 0x8000000080008081, 0x8000000000008009, 0x1, 0x1
  .quad 0x8000000000008002, 0x8000000000008002, 0x8a, 0x88, 0x1, 0x1, 0x8000000000000080, 0x8000000000000080
  .quad 0x80008009, 0x8000000a, 0x1, 0x1, 0x800a, 0x800a, 0x8000808b, 0x800000000000008b
  .quad 0x1, 0x1, 0x800000008000000a, 0x800000008000000a, 0x8000000000008089, 0x8000000000008003, 0x1, 0x1
  .quad 0x8000000080008081, 0x8000000080008081, 0x8000000000008002, 0x8000000000000080, 0x1, 0x1, 0x8000000000008080, 0x8000000000008080
  .quad 0x800a, 0x800000008000000a, 0x1, 0x1, 0x80000001, 0x80000001, 0x8000000080008081, 0x8000000000008080
  .quad 0x1, 0x1, 0x8000000080008008, 0x8000000080008008, 0x80000001, 0x8000000080008008, 0x0, 0x0
FASTP_TEXT
