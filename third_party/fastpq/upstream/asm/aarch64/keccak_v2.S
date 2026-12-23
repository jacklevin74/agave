#include "fastp_asm_a64.h"
/* Written by gen/main.py.
 * The Keccak pool. */

FASTP_TEXT
  .arch_extension sha3

FASTP_TEXT fastpq_keccak_absorb_v2
/* one136 and one168 continue here, with the size of a block in x3. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_absorb_v2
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
  stp x2, x3, [sp, #48]
  mov x3, x0
  stp x0, x1, [sp, #16]
  ldp x27, x16, [x3]
  ldp x2, x22, [x3, #16]
  ldp x7, x10, [x3, #32]
  ldp x4, x1, [x3, #48]
  ldp x24, x15, [x3, #64]
  ldp x13, x23, [x3, #80]
  ldp x21, x20, [x3, #96]
  ldp x29, x8, [x3, #112]
  ldp x19, x5, [x3, #128]
  ldp x9, x11, [x3, #144]
  ldp x17, x28, [x3, #160]
  ldp x0, x30, [x3, #176]
  ldr x12, [x3, #192]
  ror x16, x16, #44
  ror x2, x2, #44
  ldr x26, [sp, #24]
  ror x10, x10, #29
  ror x4, x4, #20
  ror x1, x1, #3
  ldr x25, [sp, #56]
  ror x24, x24, #45
  ror x15, x15, #62
  ror x13, x13, #1
  ror x23, x23, #7
  ror x21, x21, #26
  ror x20, x20, #8
  ror x29, x29, #18
  ror x8, x8, #27
  ror x19, x19, #36
  ror x5, x5, #10
  ror x9, x9, #16
  ror x11, x11, #57
  ror x17, x17, #63
  ror x28, x28, #56
  ror x0, x0, #39
  ror x30, x30, #41
  ror x12, x12, #2
Lfastpq_keccak_absorb_v2_block:
  tbz x25, #5, Lfastpq_keccak_absorb_v2_short
  ldp x3, x6, [x26, #136]
  eor x5, x5, x3, ror #10
  eor x9, x9, x6, ror #16
  ldp x3, x6, [x26, #152]
  eor x11, x11, x3, ror #57
  eor x17, x17, x6, ror #63
Lfastpq_keccak_absorb_v2_short:
  FASTP_ADR x3, Lkeccak_v2_rounds01
  add x25, x26, x25
  str x3, [sp, #8]
  ldp x3, x6, [x26]
  str x25, [sp, #24]
  eor x14, x27, x3
  eor x27, x16, x6, ror #44
  ldp x3, x6, [x26, #16]
  eor x2, x2, x3, ror #44
  eor x22, x22, x6
  ldp x3, x6, [x26, #32]
  eor x16, x7, x3
  eor x25, x10, x6, ror #29
  ldp x3, x6, [x26, #48]
  eor x7, x4, x3, ror #20
  eor x10, x1, x6, ror #3
  ldp x3, x6, [x26, #64]
  eor x4, x24, x3, ror #45
  eor x15, x15, x6, ror #62
  ldp x3, x6, [x26, #80]
  eor x13, x13, x3, ror #1
  eor x23, x23, x6, ror #7
  ldp x3, x6, [x26, #96]
  eor x1, x21, x3, ror #26
  eor x21, x20, x6, ror #8
  ldp x3, x6, [x26, #112]
  eor x24, x29, x3, ror #18
  ldr x3, [x26, #128]
  eor x8, x8, x6, ror #27
  eor x29, x19, x3, ror #36
  str x24, [sp]
  eor x24, x24, x15, ror #20
  eor x20, x24, x11, ror #25
  eor x3, x28, x7, ror #36
  eor x6, x2, x10, ror #41
  eor x26, x3, x27, ror #12
  eor x3, x26, x23, ror #49
  eor x20, x20, x12, ror #16
  eor x26, x30, x4, ror #60
  eor x19, x25, x8, ror #2
  eor x3, x3, x29, ror #20
  eor x24, x26, x9, ror #25
  b Lfastpq_keccak_absorb_v2_second
  .p2align 6
Lfastpq_keccak_absorb_v2_first:
  eor x29, x21, x3, ror #30
  eor x21, x10, x8, ror #5
  eor x10, x5, x6, ror #33
  eor x5, x12, x17, ror #46
  eor x17, x27, x10, ror #23
  eor x21, x21, x19, ror #18
  eor x10, x5, x4, ror #7
  eor x29, x29, x14, ror #28
  eor x4, x17, x4, ror #9
  eor x26, x10, x26, ror #35
  eor x9, x4, x9, ror #21
  eor x29, x30, x29, ror #35
  eor x21, x21, x13, ror #34
  eor x5, x5, x21, ror #21
  eor x17, x17, x29, ror #63
  eor x28, x17, x28, ror #2
  eor x12, x17, x12
  eor x30, x10, x30
  eor x16, x17, x16, ror #62
  eor x19, x4, x19, ror #39
  eor x21, x29, x21, ror #19
  eor x29, x4, x13, ror #55
  eor x3, x10, x3, ror #1
  eor x13, x21, x0, ror #20
  eor x23, x5, x23, ror #20
  eor x6, x5, x6, ror #57
  eor x22, x5, x22, ror #49
  eor x0, x10, x15, ror #37
  eor x15, x4, x8, ror #26
  eor x10, x10, x14, ror #63
  eor x8, x5, x27, ror #1
  eor x14, x21, x7, ror #8
  eor x25, x21, x25, ror #28
  eor x20, x21, x20, ror #57
  eor x27, x21, x11, ror #44
  eor x5, x5, x1, ror #24
  eor x21, x17, x2, ror #7
  bic x1, x15, x25, ror #17
  bic x7, x25, x10, ror #42
  bic x11, x28, x8, ror #55
  eor x24, x4, x24, ror #62
  bic x2, x8, x15, ror #31
  eor x7, x28, x7, ror #39
  eor x4, x25, x2, ror #16
  bic x28, x10, x28, ror #47
  eor x15, x15, x11, ror #42
  eor x25, x8, x28, ror #26
  orn x28, x30, x27, ror #20
  bic x11, x16, x22, ror #56
  ldr x8, [sp]
  eor x8, x17, x8, ror #46
  bic x17, x30, x16, ror #50
  eor x2, x19, x11, ror #30
  bic x11, x0, x8, ror #2
  eon x16, x28, x16, ror #50
  bic x28, x22, x19, ror #42
  bic x19, x19, x27
  eor x10, x10, x1, ror #5
  eor x27, x27, x28, ror #22
  eor x28, x23, x11, ror #15
  bic x11, x8, x23, ror #47
  eor x19, x30, x19, ror #20
  bic x1, x24, x13, ror #6
  bic x30, x9, x14, ror #61
  eor x22, x17, x22, ror #42
  eor x1, x3, x1, ror #11
  eor x30, x0, x30, ror #42
  eor x17, x9, x11, ror #24
  bic x11, x26, x12, ror #9
  bic x0, x14, x0, ror #25
  eor x0, x8, x0, ror #37
  bic x8, x20, x26, ror #38
  str x1, [sp]
  eor x8, x12, x8, ror #17
  bic x23, x23, x9, ror #57
  eor x11, x5, x11, ror #21
  bic x9, x12, x5, ror #34
  eor x1, x1, x15, ror #20
  eor x12, x14, x23, ror #10
  ldr x14, [sp, #8]
  bic x5, x5, x29, ror #41
  ldr x23, [x14]
  eor x9, x29, x9, ror #53
  eor x14, x19, x23
  bic x19, x29, x20, ror #6
  eor x5, x20, x5, ror #17
  eor x29, x26, x19, ror #20
  bic x20, x3, x21, ror #10
  bic x19, x21, x6, ror #46
  eor x26, x1, x11, ror #25
  eor x23, x24, x19, ror #63
  eor x1, x6, x20, ror #8
  eor x20, x28, x7, ror #36
  bic x19, x6, x24, ror #19
  eor x6, x2, x10, ror #41
  bic x24, x13, x3, ror #47
  eor x3, x20, x27, ror #12
  eor x3, x3, x23, ror #49
  eor x21, x21, x24, ror #7
  eor x20, x26, x12, ror #16
  eor x13, x13, x19, ror #39
  eor x26, x30, x4, ror #60
  eor x19, x25, x8, ror #2
  eor x3, x3, x29, ror #20
  eor x24, x26, x9, ror #25
Lfastpq_keccak_absorb_v2_second:
  eor x19, x19, x17, ror #30
  eor x26, x6, x0, ror #5
  eor x6, x24, x21, ror #33
  eor x24, x16, x20, ror #46
  eor x20, x22, x6, ror #23
  eor x6, x26, x1, ror #18
  eor x26, x24, x3, ror #7
  eor x19, x19, x13, ror #28
  eor x3, x20, x3, ror #9
  eor x25, x26, x25, ror #35
  eor x2, x3, x2, ror #21
  eor x19, x14, x19, ror #35
  eor x6, x6, x5, ror #34
  eor x24, x24, x6, ror #21
  eor x20, x20, x19, ror #63
  eor x15, x20, x15, ror #2
  eor x16, x20, x16
  eor x14, x26, x14
  eor x12, x20, x12, ror #62
  eor x1, x3, x1, ror #39
  eor x6, x19, x6, ror #19
  eor x19, x3, x5, ror #55
  eor x17, x26, x17, ror #1
  eor x5, x6, x27, ror #20
  eor x4, x24, x4, ror #20
  eor x21, x24, x21, ror #57
  eor x27, x24, x9, ror #49
  eor x8, x26, x8, ror #37
  eor x9, x3, x0, ror #26
  eor x0, x26, x13, ror #63
  eor x26, x24, x22, ror #1
  eor x13, x6, x28, ror #8
  eor x28, x6, x29, ror #28
  eor x29, x6, x23, ror #57
  eor x22, x6, x7, ror #44
  eor x30, x24, x30, ror #24
  eor x6, x20, x11, ror #7
  bic x24, x9, x28, ror #17
  bic x11, x28, x0, ror #42
  bic x7, x15, x26, ror #55
  eor x10, x3, x10, ror #62
  bic x3, x26, x9, ror #31
  eor x11, x15, x11, ror #39
  eor x23, x28, x3, ror #16
  bic x3, x0, x15, ror #47
  eor x28, x9, x7, ror #42
  eor x26, x26, x3, ror #26
  orn x7, x14, x22, ror #20
  bic x3, x12, x27, ror #56
  ldr x9, [sp]
  eor x15, x20, x9, ror #46
  bic x20, x14, x12, ror #50
  eor x9, x1, x3, ror #30
  bic x3, x8, x15, ror #2
  eon x12, x7, x12, ror #50
  bic x7, x27, x1, ror #42
  bic x1, x1, x22
  eor x24, x0, x24, ror #5
  eor x0, x22, x7, ror #22
  eor x7, x4, x3, ror #15
  bic x22, x15, x4, ror #47
  eor x14, x14, x1, ror #20
  bic x1, x10, x5, ror #6
  bic x3, x2, x13, ror #61
  eor x27, x20, x27, ror #42
  eor x20, x17, x1, ror #11
  eor x1, x8, x3, ror #42
  eor x3, x2, x22, ror #24
  bic x22, x25, x16, ror #9
  bic x8, x13, x8, ror #25
  eor x8, x15, x8, ror #37
  bic x15, x29, x25, ror #38
  str x20, [sp]
  eor x15, x16, x15, ror #17
  bic x4, x4, x2, ror #57
  eor x2, x30, x22, ror #21
  bic x22, x16, x30, ror #34
  eor x20, x20, x28, ror #20
  eor x16, x13, x4, ror #10
  ldr x4, [sp, #8]
  bic x13, x30, x19, ror #41
  ldr x30, [x4, #16]
  eor x22, x19, x22, ror #53
  eor x30, x14, x30
  bic x19, x19, x29, ror #6
  eor x13, x29, x13, ror #17
  eor x25, x25, x19, ror #20
  ldr x29, [x4, #24]
  add x19, x4, #32
  str x19, [sp, #8]
  bic x19, x17, x6, ror #10
  bic x4, x6, x21, ror #46
  eor x14, x20, x2, ror #25
  eor x20, x10, x4, ror #63
  eor x19, x21, x19, ror #8
  eor x4, x7, x11, ror #36
  bic x21, x21, x10, ror #19
  eor x10, x9, x24, ror #41
  bic x17, x5, x17, ror #47
  eor x4, x4, x0, ror #12
  eor x4, x4, x20, ror #49
  eor x6, x6, x17, ror #7
  eor x17, x14, x16, ror #16
  eor x14, x5, x21, ror #39
  eor x5, x1, x23, ror #60
  eor x21, x26, x15, ror #2
  eor x4, x4, x25, ror #20
  eor x5, x5, x22, ror #25
  cbnz x29, Lfastpq_keccak_absorb_v2_first
  eor x21, x21, x3, ror #30
  eor x10, x10, x8, ror #5
  eor x29, x5, x6, ror #33
  eor x5, x12, x17, ror #46
  eor x29, x27, x29, ror #23
  eor x10, x10, x19, ror #18
  eor x17, x5, x4, ror #7
  eor x21, x21, x14, ror #28
  eor x4, x29, x4, ror #9
  eor x26, x17, x26, ror #35
  eor x9, x4, x9, ror #21
  eor x21, x30, x21, ror #35
  eor x10, x10, x13, ror #34
  eor x5, x5, x10, ror #21
  eor x29, x29, x21, ror #63
  eor x28, x29, x28, ror #2
  eor x12, x29, x12
  eor x30, x17, x30
  eor x16, x29, x16, ror #62
  eor x19, x4, x19, ror #39
  eor x10, x21, x10, ror #19
  eor x21, x4, x13, ror #55
  eor x3, x17, x3, ror #1
  eor x13, x10, x0, ror #20
  eor x23, x5, x23, ror #20
  eor x6, x5, x6, ror #57
  eor x22, x5, x22, ror #49
  eor x0, x17, x15, ror #37
  eor x15, x4, x8, ror #26
  eor x17, x17, x14, ror #63
  eor x8, x5, x27, ror #1
  eor x27, x10, x7, ror #8
  eor x7, x10, x25, ror #28
  eor x25, x10, x20, ror #57
  eor x11, x10, x11, ror #44
  eor x5, x5, x1, ror #24
  eor x14, x29, x2, ror #7
  bic x1, x15, x7, ror #17
  bic x10, x7, x17, ror #42
  bic x2, x28, x8, ror #55
  eor x20, x4, x24, ror #62
  bic x24, x8, x15, ror #31
  eor x4, x28, x10, ror #39
  eor x24, x7, x24, ror #16
  bic x7, x17, x28, ror #47
  eor x15, x15, x2, ror #42
  eor x10, x8, x7, ror #26
  orn x7, x30, x11, ror #20
  bic x2, x16, x22, ror #56
  ldr x28, [sp]
  eor x8, x29, x28, ror #46
  bic x29, x30, x16, ror #50
  eor x2, x19, x2, ror #30
  bic x28, x0, x8, ror #2
  eon x7, x7, x16, ror #50
  bic x16, x22, x19, ror #42
  bic x19, x19, x11
  eor x1, x17, x1, ror #5
  eor x16, x11, x16, ror #22
  eor x28, x23, x28, ror #15
  bic x17, x8, x23, ror #47
  eor x19, x30, x19, ror #20
  bic x11, x20, x13, ror #6
  bic x30, x9, x27, ror #61
  eor x22, x29, x22, ror #42
  eor x29, x3, x11, ror #11
  eor x30, x0, x30, ror #42
  eor x17, x9, x17, ror #24
  bic x11, x26, x12, ror #9
  bic x0, x27, x0, ror #25
  eor x0, x8, x0, ror #37
  bic x8, x25, x26, ror #38
  eor x8, x12, x8, ror #17
  bic x23, x23, x9, ror #57
  eor x11, x5, x11, ror #21
  bic x9, x12, x5, ror #34
  eor x12, x27, x23, ror #10
  ldr x27, [sp, #8]
  bic x23, x5, x21, ror #41
  ldr x5, [x27]
  eor x9, x21, x9, ror #53
  eor x27, x19, x5
  bic x19, x21, x25, ror #6
  eor x5, x25, x23, ror #17
  eor x19, x26, x19, ror #20
  bic x25, x3, x14, ror #10
  bic x26, x14, x6, ror #46
  eor x23, x20, x26, ror #63
  eor x21, x6, x25, ror #8
  bic x25, x6, x20, ror #19
  bic x26, x13, x3, ror #47
  eor x20, x14, x26, ror #7
  eor x13, x13, x25, ror #39
  ldp x14, x25, [sp, #48]
  ldp x3, x26, [sp, #16]
  sub x14, x14, #1
  str x14, [sp, #48]
  cbnz x14, Lfastpq_keccak_absorb_v2_block
  ror x16, x16, #20
  ror x2, x2, #20
  ror x10, x10, #35
  ror x4, x4, #44
  ror x1, x1, #61
  ror x24, x24, #19
  stp x27, x16, [x3]
  ror x15, x15, #2
  ror x13, x13, #63
  ror x23, x23, #57
  stp x2, x22, [x3, #16]
  ror x21, x21, #38
  ror x20, x20, #56
  ror x29, x29, #46
  stp x7, x10, [x3, #32]
  ror x8, x8, #37
  ror x19, x19, #28
  ror x5, x5, #54
  stp x4, x1, [x3, #48]
  ror x9, x9, #48
  ror x11, x11, #7
  ror x17, x17, #1
  stp x24, x15, [x3, #64]
  ror x28, x28, #8
  ror x0, x0, #25
  ror x30, x30, #23
  stp x13, x23, [x3, #80]
  ror x12, x12, #62
  stp x21, x20, [x3, #96]
  stp x29, x8, [x3, #112]
  stp x19, x5, [x3, #128]
  stp x9, x11, [x3, #144]
  stp x17, x28, [x3, #160]
  stp x0, x30, [x3, #176]
  str x12, [x3, #192]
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
FASTP_END fastpq_keccak_absorb_v2

FASTP_TEXT fastpq_keccak_one136_v2
/* Adds x2 blocks of 136 bytes at x1 to the 25 words at x0, permuting after each. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_one136_v2
  movz x3, #136
  b fastpq_keccak_absorb_v2
FASTP_END fastpq_keccak_one136_v2

FASTP_TEXT fastpq_keccak_one168_v2
/* Adds x2 blocks of 168 bytes at x1 to the 25 words at x0, permuting after each. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_one168_v2
  movz x3, #168
  b fastpq_keccak_absorb_v2
FASTP_END fastpq_keccak_one168_v2

FASTP_TEXT fastpq_keccak_run3_v2
/* run3 of c/machine.h. Slot 0 is the first 25 words at x0, the other two are interleaved word by word in 50 words from x0 + 208 on. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_run3_v2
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
  mov x22, x0
  stp x0, x1, [sp, #16]
  stp x2, x3, [sp, #32]
  stp x4, x5, [sp, #48]
  ldp q18, q23, [x0, #208]
  ldp q31, q12, [x0, #240]
  ldp q8, q30, [x0, #272]
  ldp q29, q16, [x0, #304]
  ldp q24, q22, [x0, #336]
  ldp q5, q0, [x0, #368]
  ldp q9, q17, [x0, #400]
  ldp q1, q20, [x0, #432]
  ldp q19, q6, [x0, #464]
  ldp q11, q14, [x0, #496]
  ldp q15, q27, [x0, #528]
  ldp q4, q26, [x0, #560]
  ldr q21, [x0, #592]
  ldp x26, x21, [x22]
  ldp x2, x29, [x22, #16]
  ldp x17, x30, [x22, #32]
  ldp x10, x1, [x22, #48]
  ldp x7, x12, [x22, #64]
  ldp x0, x27, [x22, #80]
  ldp x5, x13, [x22, #96]
  ldp x9, x11, [x22, #112]
  ldp x25, x24, [x22, #128]
  ldp x8, x15, [x22, #144]
  ldp x23, x3, [x22, #160]
  ldp x16, x19, [x22, #176]
  ldr x4, [x22, #192]
  ror x21, x21, #44
  ror x2, x2, #44
  ror x30, x30, #29
  ror x10, x10, #20
  ror x1, x1, #3
  ror x7, x7, #45
  ror x12, x12, #62
  ror x0, x0, #1
  ror x27, x27, #7
  ror x5, x5, #26
  ror x13, x13, #8
  ror x9, x9, #18
  ror x11, x11, #27
  ror x25, x25, #36
  ror x24, x24, #10
  ror x8, x8, #16
  ror x15, x15, #57
  ror x23, x23, #63
  ror x3, x3, #56
  ror x16, x16, #39
  ror x19, x19, #41
  ror x4, x4, #2
Lfastpq_keccak_run3_v2_block:
  ldp x20, x6, [sp, #32]
  FASTP_ADR x14, Lkeccak_v2_rounds11
  str x14, [sp, #8]
  ldp d25, d3, [x6]
  add x22, x20, #136
  add x28, x6, #136
  stp x22, x28, [sp, #32]
  ldp x22, x28, [x20]
  eor v7.16b, v18.16b, v25.16b
  eor v23.16b, v23.16b, v3.16b
  ldp d25, d3, [x6, #16]
  eor x26, x26, x22
  eor v10.16b, v31.16b, v25.16b
  eor v12.16b, v12.16b, v3.16b
  ldp d25, d3, [x6, #32]
  eor v31.16b, v8.16b, v25.16b
  eor v2.16b, v30.16b, v3.16b
  ldp d25, d3, [x6, #48]
  eor v30.16b, v29.16b, v25.16b
  eor v13.16b, v16.16b, v3.16b
  ldp d25, d3, [x6, #64]
  eor v29.16b, v24.16b, v25.16b
  eor v22.16b, v22.16b, v3.16b
  ldp d25, d3, [x6, #80]
  eor v24.16b, v5.16b, v25.16b
  eor v0.16b, v0.16b, v3.16b
  ldp d25, d3, [x6, #96]
  eor v18.16b, v9.16b, v25.16b
  eor v16.16b, v17.16b, v3.16b
  ldp d25, d3, [x6, #112]
  eor v5.16b, v1.16b, v25.16b
  ldr d25, [x6, #128]
  eor x6, x21, x28, ror #44
  ldp x22, x28, [x20, #16]
  eor v9.16b, v20.16b, v3.16b
  eor x21, x2, x22, ror #44
  eor x14, x29, x28
  ldp x22, x28, [x20, #32]
  eor v8.16b, v19.16b, v25.16b
  eor x17, x17, x22
  eor x29, x30, x28, ror #29
  ldp x22, x28, [x20, #48]
  eor x10, x10, x22, ror #20
  eor x2, x1, x28, ror #3
  ldp x22, x28, [x20, #64]
  eor x7, x7, x22, ror #45
  eor x30, x12, x28, ror #62
  ldp x22, x28, [x20, #80]
  eor x0, x0, x22, ror #1
  eor x12, x27, x28, ror #7
  ldp x22, x28, [x20, #96]
  eor x27, x5, x22, ror #26
  eor x1, x13, x28, ror #8
  ldp x22, x28, [x20, #112]
  eor x9, x9, x22, ror #18
  ldr x22, [x20, #128]
  eor x11, x11, x28, ror #27
  eor x25, x25, x22, ror #36
  str x4, [sp]
  eor x4, x17, x4, ror #62
  eor v28.16b, v23.16b, v30.16b
  eor v1.16b, v22.16b, v31.16b
  eor x22, x4, x9, ror #46
  eor v1.16b, v1.16b, v21.16b
  eor v19.16b, v28.16b, v27.16b
  eor x20, x2, x16, ror #28
  eor3 v20.16b, v11.16b, v29.16b, v12.16b
  eor x5, x7, x8, ror #29
  eor x13, x20, x27, ror #41
  eor x13, x13, x21, ror #23
  eor3 v25.16b, v19.16b, v0.16b, v8.16b
  eor v17.16b, v6.16b, v18.16b
  eor3 v3.16b, v1.16b, v14.16b, v5.16b
  eor x4, x22, x15, ror #7
  eor v28.16b, v17.16b, v4.16b
  eor x28, x3, x6, ror #12
  eor v28.16b, v28.16b, v13.16b
  eor x20, x29, x0, ror #28
  eor x22, x5, x1, ror #37
  eor v1.16b, v9.16b, v2.16b
  add v17.2d, v3.2d, v3.2d
  eor x5, x22, x19, ror #4
  eor3 v20.16b, v20.16b, v26.16b, v16.16b
  eor x22, x13, x24, ror #57
  rax1 v19.2d, v25.2d, v20.2d
  eor x13, x4, x30, ror #2
  eor x28, x28, x12, ror #49
  xar v4.2d, v4.2d, v19.2d, #3
  eor v1.16b, v1.16b, v15.16b
  eor v1.16b, v1.16b, v24.16b
  rax1 v25.2d, v3.2d, v25.2d
  xar v2.2d, v2.2d, v25.2d, #28
  eor v1.16b, v1.16b, v7.16b
  b Lfastpq_keccak_run3_v2_second
  .p2align 6
Lfastpq_keccak_run3_v2_first:
  eor x10, x17, x9, ror #30
  rax1 v18.2d, v18.2d, v22.2d
  eor v6.16b, v6.16b, v28.16b
  sri v16.2d, v26.2d, #63
  eor x17, x2, x5, ror #20
  eor v25.16b, v18.16b, v25.16b
  eor v26.16b, v6.16b, v16.16b
  add v16.2d, v6.2d, v6.2d
  eor x2, x17, x15, ror #36
  sri v16.2d, v6.2d, #63
  eor x17, x10, x19, ror #2
  xar v23.2d, v23.2d, v3.2d, #61
  eor v16.16b, v22.16b, v16.16b
  eor x10, x0, x7, ror #62
  eor v22.16b, v1.16b, v4.16b
  xar v29.2d, v29.2d, v16.2d, #19
  xar v10.2d, v10.2d, v26.2d, #43
  eor v4.16b, v1.16b, v19.16b
  eor x25, x4, x25, ror #19
  eor x0, x0, x2, ror #7
  xar v15.2d, v15.2d, v3.2d, #46
  eor x2, x25, x2, ror #9
  eor x17, x30, x17, ror #35
  eor x13, x10, x13, ror #24
  eor x6, x2, x6, ror #39
  xar v6.2d, v2.2d, v16.2d, #54
  xar v2.2d, v30.2d, v26.2d, #36
  eor x4, x10, x4, ror #1
  eor v19.16b, v3.16b, v9.16b
  eor x7, x17, x7, ror #60
  eor x8, x2, x8, ror #55
  eor x22, x2, x22, ror #62
  eor x23, x2, x23, ror #21
  shl v9.2d, v4.2d, #43
  xar v30.2d, v17.2d, v18.2d, #44
  eor x17, x25, x17, ror #63
  eor v17.16b, v3.16b, v7.16b
  eor x25, x7, x5, ror #28
  xar v21.2d, v21.2d, v18.2d, #37
  eor x5, x10, x16, ror #57
  xar v7.2d, v14.2d, v26.2d, #8
  eor v14.16b, v16.16b, v12.16b
  eor x2, x2, x1, ror #26
  eor x16, x17, x29, ror #46
  sri v9.2d, v4.2d, #21
  shl v12.2d, v14.2d, #44
  xar v4.2d, v11.2d, v18.2d, #25
  eor v3.16b, v1.16b, v28.16b
  eor x1, x17, x27, ror #7
  bic x29, x4, x2, ror #31
  shl v28.2d, v25.2d, #14
  eor x19, x0, x19, ror #37
  eor x24, x10, x24, ror #49
  eor v11.16b, v18.16b, v20.16b
  eor x27, x0, x14, ror #35
  sri v28.2d, v25.2d, #50
  eor x14, x0, x20, ror #63
  shl v25.2d, v19.2d, #41
  eor x3, x10, x3, ror #20
  sri v12.2d, v14.2d, #20
  bic v18.16b, v23.16b, v30.16b
  xar v14.2d, v5.2d, v1.2d, #49
  xar v1.2d, v13.2d, v16.2d, #63
  shl v5.2d, v11.2d, #8
  eor x9, x0, x9, ror #1
  eor x20, x7, x28, ror #20
  eor x15, x7, x15, ror #44
  eor x28, x17, x26
  eor x26, x0, x30
  eor x10, x7, x21, ror #8
  eor x21, x17, x12, ror #2
  shl v20.2d, v22.2d, #6
  xar v24.2d, v24.2d, v26.2d, #39
  eor v13.16b, v26.16b, v27.16b
  shl v26.2d, v3.2d, #62
  bic x30, x21, x4, ror #55
  eor x11, x7, x11, ror #57
  eor v27.16b, v16.16b, v31.16b
  eor x7, x25, x29, ror #16
  bic x29, x14, x21, ror #47
  sri v25.2d, v19.2d, #23
  eor x30, x2, x30, ror #42
  bic v16.16b, v2.16b, v8.16b
  bic x12, x3, x23, ror #57
  bic v31.16b, v30.16b, v2.16b
  eor x29, x4, x29, ror #26
  eor v2.16b, v2.16b, v18.16b
  shl v19.2d, v27.2d, #2
  bic x0, x16, x3, ror #47
  shl v18.2d, v13.2d, #55
  sri v26.2d, v3.2d, #2
  bic x2, x2, x25, ror #17
  bic x4, x10, x19, ror #25
  bic x25, x25, x14, ror #42
  bic v3.16b, v12.16b, v17.16b
  sri v5.2d, v11.2d, #56
  eor x2, x14, x2, ror #5
  eor x12, x10, x12, ror #10
  bic x14, x23, x10, ror #61
  ldr x10, [sp]
  bic v11.16b, v29.16b, v23.16b
  eor x17, x17, x10, ror #62
  sri v18.2d, v13.2d, #9
  sri v20.2d, v22.2d, #58
  eor v22.16b, v8.16b, v31.16b
  bic x10, x19, x16, ror #2
  eor x23, x23, x0, ror #24
  bcax v13.16b, v23.16b, v8.16b, v29.16b
  eor v29.16b, v29.16b, v16.16b
  bic v8.16b, v14.16b, v6.16b
  eor x3, x3, x10, ror #15
  eor x16, x16, x4, ror #37
  bic x0, x17, x24, ror #56
  bcax v23.16b, v12.16b, v10.16b, v9.16b
  eor v31.16b, v28.16b, v3.16b
  bic x10, x26, x17, ror #50
  bic v16.16b, v9.16b, v12.16b
  eor x19, x19, x14, ror #42
  str x12, [sp]
  orn x4, x26, x15, ror #20
  bic v3.16b, v17.16b, v28.16b
  eor x14, x10, x24, ror #42
  eor v12.16b, v10.16b, v3.16b
  sri v19.2d, v27.2d, #62
  bcax v10.16b, v9.16b, v28.16b, v10.16b
  eor x10, x21, x25, ror #39
  eon x17, x4, x17, ror #50
  eor v30.16b, v30.16b, v11.16b
  bic x4, x24, x6, ror #42
  eor v8.16b, v0.16b, v8.16b
  bic x24, x8, x11, ror #6
  eor x21, x6, x0, ror #30
  eor x25, x27, x24, ror #20
  bic x24, x27, x28, ror #9
  bic v3.16b, v21.16b, v7.16b
  bic x0, x6, x15
  eor x6, x15, x4, ror #22
  bic v27.16b, v7.16b, v14.16b
  eor x4, x26, x0, ror #20
  eor v11.16b, v14.16b, v3.16b
  bic x0, x5, x22, ror #19
  bic v3.16b, v25.16b, v4.16b
  bcax v9.16b, v21.16b, v6.16b, v0.16b
  eor x15, x13, x24, ror #21
  bic x26, x13, x8, ror #41
  bic v14.16b, v0.16b, v21.16b
  bcax v21.16b, v19.16b, v18.16b, v26.16b
  bcax v0.16b, v20.16b, v5.16b, v24.16b
  eor x0, x20, x0, ror #39
  bic x13, x28, x13, ror #34
  eor v6.16b, v6.16b, v27.16b
  eor v17.16b, v17.16b, v16.16b
  eor x24, x11, x26, ror #17
  bcax v16.16b, v5.16b, v1.16b, v15.16b
  bic v28.16b, v15.16b, v5.16b
  eor v27.16b, v18.16b, v3.16b
  bic x26, x9, x1, ror #10
  eor x8, x8, x13, ror #53
  bcax v5.16b, v15.16b, v20.16b, v1.16b
  bic x11, x11, x27, ror #38
  bcax v15.16b, v26.16b, v4.16b, v18.16b
  bic x27, x20, x9, ror #47
  bic x13, x22, x20, ror #6
  bic x20, x1, x5, ror #46
  eor v18.16b, v24.16b, v28.16b
  eor x11, x28, x11, ror #17
  eor x1, x1, x27, ror #7
  bic v3.16b, v19.16b, v25.16b
  eor x27, x17, x12, ror #62
  eor x9, x9, x13, ror #11
  eor v28.16b, v23.16b, v30.16b
  ldr x13, [sp, #8]
  eor v14.16b, v7.16b, v14.16b
  eor v7.16b, v22.16b, v31.16b
  bic v24.16b, v24.16b, v20.16b
  eor x28, x27, x9, ror #46
  eor v7.16b, v7.16b, v21.16b
  eor v28.16b, v28.16b, v27.16b
  eor v24.16b, v1.16b, v24.16b
  ldr q1, [x13]
  bic v26.16b, v26.16b, v19.16b
  eor x12, x2, x16, ror #28
  eor x27, x5, x26, ror #8
  eor3 v19.16b, v11.16b, v29.16b, v12.16b
  eor x5, x7, x8, ror #29
  eor v4.16b, v4.16b, v3.16b
  eor x26, x12, x27, ror #41
  eor v26.16b, v25.16b, v26.16b
  eor x12, x22, x20, ror #63
  eor x22, x26, x21, ror #23
  ldr x26, [x13, #16]
  eor3 v25.16b, v28.16b, v0.16b, v8.16b
  eor v20.16b, v6.16b, v18.16b
  eor3 v3.16b, v7.16b, v14.16b, v5.16b
  eor x13, x28, x15, ror #7
  eor v7.16b, v17.16b, v1.16b
  eor x26, x4, x26
  eor v17.16b, v20.16b, v4.16b
  eor x4, x3, x6, ror #12
  eor v28.16b, v17.16b, v13.16b
  eor x20, x29, x0, ror #28
  eor x28, x5, x1, ror #37
  eor v1.16b, v9.16b, v2.16b
  add v17.2d, v3.2d, v3.2d
  eor x5, x28, x19, ror #4
  eor3 v20.16b, v19.16b, v26.16b, v16.16b
  eor x22, x22, x24, ror #57
  rax1 v19.2d, v25.2d, v20.2d
  eor x13, x13, x30, ror #2
  eor x28, x4, x12, ror #49
  xar v4.2d, v4.2d, v19.2d, #3
  eor v1.16b, v1.16b, v15.16b
  eor v1.16b, v1.16b, v24.16b
  rax1 v25.2d, v3.2d, v25.2d
  xar v2.2d, v2.2d, v25.2d, #28
  eor v1.16b, v1.16b, v7.16b
Lfastpq_keccak_run3_v2_second:
  eor x20, x20, x23, ror #30
  rax1 v20.2d, v20.2d, v1.2d
  eor v28.16b, v28.16b, v10.16b
  sri v17.2d, v3.2d, #63
  eor x28, x28, x25, ror #20
  eor v3.16b, v20.16b, v21.16b
  eor v17.16b, v28.16b, v17.16b
  add v21.2d, v28.2d, v28.2d
  eor x4, x28, x10, ror #36
  sri v21.2d, v28.2d, #63
  eor x20, x20, x11, ror #2
  xar v24.2d, v24.2d, v25.2d, #61
  eor v28.16b, v1.16b, v21.16b
  eor x28, x13, x22, ror #62
  eor v21.16b, v19.16b, v13.16b
  xar v13.2d, v8.2d, v28.2d, #19
  xar v11.2d, v11.2d, v17.2d, #43
  eor v8.16b, v19.16b, v18.16b
  eor x5, x14, x5, ror #19
  eor x13, x13, x4, ror #7
  xar v15.2d, v15.2d, v25.2d, #46
  eor x4, x5, x4, ror #9
  eor x20, x26, x20, ror #35
  eor x19, x28, x19, ror #24
  eor x27, x4, x27, ror #39
  xar v18.2d, v0.2d, v28.2d, #54
  xar v0.2d, v12.2d, v17.2d, #36
  eor x14, x28, x14, ror #1
  eor v1.16b, v25.16b, v9.16b
  eor x22, x20, x22, ror #60
  eor x24, x4, x24, ror #55
  eor x2, x4, x2, ror #62
  eor x21, x4, x21, ror #21
  shl v12.2d, v8.2d, #43
  xar v9.2d, v22.2d, v20.2d, #44
  eor x20, x5, x20, ror #63
  eor v7.16b, v25.16b, v7.16b
  eor x5, x22, x25, ror #28
  xar v25.2d, v31.2d, v20.2d, #37
  eor x25, x28, x1, ror #57
  xar v22.2d, v26.2d, v17.2d, #8
  eor v26.16b, v28.16b, v30.16b
  eor x1, x4, x16, ror #26
  eor x4, x20, x9, ror #46
  sri v12.2d, v8.2d, #21
  shl v30.2d, v26.2d, #44
  xar v8.2d, v5.2d, v20.2d, #25
  eor v31.16b, v19.16b, v10.16b
  eor x16, x20, x15, ror #7
  bic x9, x14, x1, ror #31
  shl v10.2d, v3.2d, #14
  eor x15, x13, x11, ror #37
  eor x8, x28, x8, ror #49
  eor v5.16b, v20.16b, v14.16b
  eor x29, x13, x29, ror #35
  sri v10.2d, v3.2d, #50
  eor x11, x13, x0, ror #63
  shl v14.2d, v1.2d, #41
  eor x28, x28, x7, ror #20
  sri v30.2d, v26.2d, #20
  bic v3.16b, v24.16b, v9.16b
  xar v20.2d, v6.2d, v19.2d, #49
  xar v23.2d, v23.2d, v28.2d, #63
  shl v19.2d, v5.2d, #8
  eor x0, x13, x23, ror #1
  eor x7, x22, x6, ror #20
  eor x6, x22, x10, ror #44
  eor x10, x20, x17
  eor x17, x13, x26
  eor x13, x22, x3, ror #8
  eor x23, x20, x30, ror #2
  shl v6.2d, v21.2d, #6
  xar v16.2d, v16.2d, v17.2d, #39
  eor v17.16b, v17.16b, v29.16b
  shl v26.2d, v31.2d, #62
  bic x26, x23, x14, ror #55
  eor x30, x22, x12, ror #57
  eor v29.16b, v28.16b, v27.16b
  eor x3, x5, x9, ror #16
  bic x9, x11, x23, ror #47
  sri v14.2d, v1.2d, #23
  eor x12, x1, x26, ror #42
  bic v28.16b, v0.16b, v4.16b
  bic x26, x28, x21, ror #57
  bic v27.16b, v9.16b, v0.16b
  eor x14, x14, x9, ror #26
  eor v0.16b, v0.16b, v3.16b
  shl v1.2d, v29.2d, #2
  bic x9, x4, x28, ror #47
  shl v3.2d, v17.2d, #55
  sri v26.2d, v31.2d, #2
  bic x22, x1, x5, ror #17
  bic x1, x13, x15, ror #25
  bic x5, x5, x11, ror #42
  bic v31.16b, v30.16b, v7.16b
  sri v19.2d, v5.2d, #56
  eor x22, x11, x22, ror #5
  eor x11, x13, x26, ror #10
  bic x13, x21, x13, ror #61
  ldr x26, [sp]
  bic v5.16b, v13.16b, v24.16b
  eor x26, x20, x26, ror #62
  sri v3.2d, v17.2d, #9
  sri v6.2d, v21.2d, #58
  eor v17.16b, v4.16b, v27.16b
  bic x20, x15, x4, ror #2
  eor x9, x21, x9, ror #24
  bcax v4.16b, v24.16b, v4.16b, v13.16b
  eor v27.16b, v13.16b, v28.16b
  bic v24.16b, v20.16b, v18.16b
  eor x21, x28, x20, ror #15
  eor x1, x4, x1, ror #37
  bic x20, x26, x8, ror #56
  bcax v13.16b, v30.16b, v11.16b, v12.16b
  eor v21.16b, v10.16b, v31.16b
  bic x4, x17, x26, ror #50
  bic v31.16b, v12.16b, v30.16b
  eor x13, x15, x13, ror #42
  str x11, [sp]
  orn x28, x17, x6, ror #20
  bic v30.16b, v7.16b, v10.16b
  eor x4, x4, x8, ror #42
  eor v30.16b, v11.16b, v30.16b
  sri v1.2d, v29.2d, #62
  bcax v28.16b, v12.16b, v10.16b, v11.16b
  eor x15, x23, x5, ror #39
  eon x26, x28, x26, ror #50
  eor v12.16b, v9.16b, v5.16b
  bic x28, x8, x27, ror #42
  eor v29.16b, v2.16b, v24.16b
  bic x5, x24, x30, ror #6
  eor x23, x27, x20, ror #30
  eor x5, x29, x5, ror #20
  bic x8, x29, x10, ror #9
  bic v10.16b, v25.16b, v22.16b
  bic x20, x27, x6
  eor x28, x6, x28, ror #22
  bic v24.16b, v22.16b, v20.16b
  eor x17, x17, x20, ror #20
  eor v10.16b, v20.16b, v10.16b
  bic x20, x25, x2, ror #19
  bic v11.16b, v14.16b, v8.16b
  bcax v9.16b, v25.16b, v18.16b, v2.16b
  eor x27, x19, x8, ror #21
  bic x6, x19, x24, ror #41
  bic v20.16b, v2.16b, v25.16b
  bcax v25.16b, v1.16b, v3.16b, v26.16b
  bcax v2.16b, v6.16b, v19.16b, v16.16b
  eor x20, x7, x20, ror #39
  bic x19, x10, x19, ror #34
  eor v5.16b, v18.16b, v24.16b
  eor v18.16b, v7.16b, v31.16b
  eor x8, x30, x6, ror #17
  bcax v24.16b, v19.16b, v23.16b, v15.16b
  bic v7.16b, v15.16b, v19.16b
  eor v31.16b, v3.16b, v11.16b
  bic x6, x0, x16, ror #10
  eor x24, x24, x19, ror #53
  bcax v11.16b, v15.16b, v6.16b, v23.16b
  bic x19, x30, x29, ror #38
  bcax v15.16b, v26.16b, v8.16b, v3.16b
  bic x30, x7, x0, ror #47
  bic x29, x2, x7, ror #6
  bic x7, x16, x25, ror #46
  eor v19.16b, v16.16b, v7.16b
  eor x19, x10, x19, ror #17
  eor x16, x16, x30, ror #7
  bic v3.16b, v1.16b, v14.16b
  eor x11, x26, x11, ror #62
  eor x29, x0, x29, ror #11
  eor v7.16b, v13.16b, v12.16b
  ldr x0, [sp, #8]
  eor v20.16b, v22.16b, v20.16b
  eor v22.16b, v17.16b, v21.16b
  bic v6.16b, v16.16b, v6.16b
  eor x30, x11, x29, ror #46
  eor v22.16b, v22.16b, v25.16b
  eor v7.16b, v7.16b, v31.16b
  eor v23.16b, v23.16b, v6.16b
  ldr q6, [x0, #32]
  bic v26.16b, v26.16b, v1.16b
  eor x10, x22, x1, ror #28
  eor x6, x25, x6, ror #8
  eor3 v1.16b, v10.16b, v27.16b, v30.16b
  eor x25, x3, x24, ror #29
  eor v8.16b, v8.16b, v3.16b
  eor x10, x10, x6, ror #41
  eor v14.16b, v14.16b, v26.16b
  eor x11, x2, x7, ror #63
  eor x7, x10, x23, ror #23
  ldr x2, [x0, #48]
  eor3 v3.16b, v7.16b, v2.16b, v29.16b
  eor v16.16b, v5.16b, v19.16b
  eor3 v26.16b, v22.16b, v20.16b, v11.16b
  ldr x10, [x0, #56]
  add x0, x0, #64
  str x0, [sp, #8]
  eor x0, x30, x27, ror #7
  eor v7.16b, v18.16b, v6.16b
  eor x30, x17, x2
  eor v22.16b, v16.16b, v8.16b
  eor x2, x21, x28, ror #12
  eor v6.16b, v22.16b, v4.16b
  eor x17, x14, x20, ror #28
  eor x25, x25, x16, ror #37
  eor v22.16b, v9.16b, v0.16b
  add v16.2d, v26.2d, v26.2d
  eor x25, x25, x13, ror #4
  eor3 v18.16b, v1.16b, v14.16b, v24.16b
  eor x7, x7, x8, ror #57
  rax1 v1.2d, v3.2d, v18.2d
  eor x0, x0, x12, ror #2
  eor x2, x2, x11, ror #49
  xar v8.2d, v8.2d, v1.2d, #3
  eor v22.16b, v22.16b, v15.16b
  eor v22.16b, v22.16b, v23.16b
  rax1 v3.2d, v26.2d, v3.2d
  xar v0.2d, v0.2d, v3.2d, #28
  eor v22.16b, v22.16b, v7.16b
  cbnz x10, Lfastpq_keccak_run3_v2_first
  eor x10, x17, x9, ror #30
  rax1 v18.2d, v18.2d, v22.2d
  eor v6.16b, v6.16b, v28.16b
  sri v16.2d, v26.2d, #63
  eor x2, x2, x5, ror #20
  eor v25.16b, v18.16b, v25.16b
  eor v26.16b, v6.16b, v16.16b
  add v16.2d, v6.2d, v6.2d
  eor x2, x2, x15, ror #36
  sri v16.2d, v6.2d, #63
  eor x10, x10, x19, ror #2
  xar v23.2d, v23.2d, v3.2d, #61
  eor v16.16b, v22.16b, v16.16b
  eor x17, x0, x7, ror #62
  eor v22.16b, v1.16b, v4.16b
  xar v4.2d, v29.2d, v16.2d, #19
  xar v6.2d, v10.2d, v26.2d, #43
  eor v19.16b, v1.16b, v19.16b
  eor x25, x4, x25, ror #19
  eor x0, x0, x2, ror #7
  xar v15.2d, v15.2d, v3.2d, #46
  eor x2, x25, x2, ror #9
  eor x10, x30, x10, ror #35
  eor x13, x17, x13, ror #24
  eor x6, x2, x6, ror #39
  xar v2.2d, v2.2d, v16.2d, #54
  xar v30.2d, v30.2d, v26.2d, #36
  eor x4, x17, x4, ror #1
  eor v9.16b, v3.16b, v9.16b
  eor x7, x10, x7, ror #60
  eor x8, x2, x8, ror #55
  eor x22, x2, x22, ror #62
  eor x23, x2, x23, ror #21
  shl v29.2d, v19.2d, #43
  xar v10.2d, v17.2d, v18.2d, #44
  eor x25, x25, x10, ror #63
  eor v17.16b, v3.16b, v7.16b
  eor x10, x7, x5, ror #28
  xar v21.2d, v21.2d, v18.2d, #37
  eor x5, x17, x16, ror #57
  xar v7.2d, v14.2d, v26.2d, #8
  eor v14.16b, v16.16b, v12.16b
  eor x16, x2, x1, ror #26
  eor x29, x25, x29, ror #46
  sri v29.2d, v19.2d, #21
  shl v12.2d, v14.2d, #44
  xar v3.2d, v11.2d, v18.2d, #25
  eor v11.16b, v1.16b, v28.16b
  eor x27, x25, x27, ror #7
  bic x2, x4, x16, ror #31
  shl v19.2d, v25.2d, #14
  eor x19, x0, x19, ror #37
  eor x24, x17, x24, ror #49
  eor v20.16b, v18.16b, v20.16b
  eor x14, x0, x14, ror #35
  sri v19.2d, v25.2d, #50
  eor x1, x0, x20, ror #63
  shl v18.2d, v9.2d, #41
  eor x3, x17, x3, ror #20
  sri v12.2d, v14.2d, #20
  bic v25.16b, v23.16b, v10.16b
  xar v14.2d, v5.2d, v1.2d, #49
  xar v28.2d, v13.2d, v16.2d, #63
  shl v1.2d, v20.2d, #8
  eor x20, x0, x9, ror #1
  eor x28, x7, x28, ror #20
  eor x15, x7, x15, ror #44
  eor x9, x25, x26
  eor x0, x0, x30
  eor x21, x7, x21, ror #8
  eor x17, x25, x12, ror #2
  shl v13.2d, v22.2d, #6
  xar v5.2d, v24.2d, v26.2d, #39
  eor v24.16b, v26.16b, v27.16b
  shl v26.2d, v11.2d, #62
  bic x12, x17, x4, ror #55
  eor x11, x7, x11, ror #57
  eor v31.16b, v16.16b, v31.16b
  eor x7, x10, x2, ror #16
  bic x30, x1, x17, ror #47
  sri v18.2d, v9.2d, #23
  eor x12, x16, x12, ror #42
  bic v27.16b, v30.16b, v8.16b
  bic x2, x3, x23, ror #57
  bic v16.16b, v10.16b, v30.16b
  eor x30, x4, x30, ror #26
  eor v30.16b, v30.16b, v25.16b
  shl v25.2d, v31.2d, #2
  bic x26, x29, x3, ror #47
  shl v9.2d, v24.2d, #55
  sri v26.2d, v11.2d, #2
  bic x4, x16, x10, ror #17
  bic x16, x21, x19, ror #25
  bic x10, x10, x1, ror #42
  bic v11.16b, v12.16b, v17.16b
  sri v1.2d, v20.2d, #56
  eor x1, x1, x4, ror #5
  eor x4, x21, x2, ror #10
  bic x21, x23, x21, ror #61
  ldr x2, [sp]
  bic v20.16b, v4.16b, v23.16b
  eor x25, x25, x2, ror #62
  sri v9.2d, v24.2d, #9
  sri v13.2d, v22.2d, #58
  eor v22.16b, v8.16b, v16.16b
  bic x2, x19, x29, ror #2
  eor x23, x23, x26, ror #24
  bcax v16.16b, v23.16b, v8.16b, v4.16b
  eor v24.16b, v4.16b, v27.16b
  bic v4.16b, v14.16b, v2.16b
  eor x3, x3, x2, ror #15
  eor x16, x29, x16, ror #37
  bic x2, x25, x24, ror #56
  bcax v23.16b, v12.16b, v6.16b, v29.16b
  eor v8.16b, v19.16b, v11.16b
  bic x26, x0, x25, ror #50
  bic v27.16b, v29.16b, v12.16b
  eor x19, x19, x21, ror #42
  orn x21, x0, x15, ror #20
  bic v11.16b, v17.16b, v19.16b
  eor x29, x26, x24, ror #42
  eor v12.16b, v6.16b, v11.16b
  sri v25.2d, v31.2d, #62
  bcax v31.16b, v29.16b, v19.16b, v6.16b
  eor x10, x17, x10, ror #39
  eon x17, x21, x25, ror #50
  eor v29.16b, v10.16b, v20.16b
  bic x26, x24, x6, ror #42
  eor v19.16b, v0.16b, v4.16b
  bic x21, x8, x11, ror #6
  eor x2, x6, x2, ror #30
  eor x25, x14, x21, ror #20
  bic x24, x14, x9, ror #9
  bic v20.16b, v21.16b, v7.16b
  bic x6, x6, x15
  eor x21, x15, x26, ror #22
  bic v6.16b, v7.16b, v14.16b
  eor x6, x0, x6, ror #20
  eor v11.16b, v14.16b, v20.16b
  bic x0, x5, x22, ror #19
  bic v4.16b, v18.16b, v3.16b
  bcax v20.16b, v21.16b, v2.16b, v0.16b
  eor x15, x13, x24, ror #21
  bic x26, x13, x8, ror #41
  bic v14.16b, v0.16b, v21.16b
  bcax v21.16b, v25.16b, v9.16b, v26.16b
  bcax v0.16b, v13.16b, v1.16b, v5.16b
  eor x0, x28, x0, ror #39
  bic x13, x9, x13, ror #34
  eor v6.16b, v2.16b, v6.16b
  eor v10.16b, v17.16b, v27.16b
  eor x24, x11, x26, ror #17
  bcax v17.16b, v1.16b, v28.16b, v15.16b
  bic v2.16b, v15.16b, v1.16b
  eor v27.16b, v9.16b, v4.16b
  bic x26, x20, x27, ror #10
  eor x8, x8, x13, ror #53
  bcax v1.16b, v15.16b, v13.16b, v28.16b
  bic x11, x11, x14, ror #38
  bcax v15.16b, v26.16b, v3.16b, v9.16b
  bic x13, x28, x20, ror #47
  bic x28, x22, x28, ror #6
  bic x14, x27, x5, ror #46
  eor v9.16b, v5.16b, v2.16b
  eor x11, x9, x11, ror #17
  eor x13, x27, x13, ror #7
  bic v2.16b, v25.16b, v18.16b
  eor x9, x20, x28, ror #11
  ldr x20, [sp, #8]
  eor v14.16b, v7.16b, v14.16b
  bic v13.16b, v5.16b, v13.16b
  eor v5.16b, v28.16b, v13.16b
  ldr q28, [x20]
  bic v26.16b, v26.16b, v25.16b
  eor x5, x5, x26, ror #8
  eor v4.16b, v3.16b, v2.16b
  eor v26.16b, v18.16b, v26.16b
  eor x27, x22, x14, ror #63
  ldr x22, [x20, #16]
  eor v18.16b, v10.16b, v28.16b
  eor x26, x6, x22
  ldp x22, x28, [sp, #16]
  ldp x14, x20, [sp, #48]
  zip2 v25.2d, v18.2d, v23.2d
  zip2 v3.2d, v31.2d, v12.2d
  zip2 v28.2d, v8.2d, v30.2d
  zip2 v2.2d, v29.2d, v16.2d
  zip2 v7.2d, v24.2d, v22.2d
  zip2 v10.2d, v5.2d, v0.2d
  add x6, x28, #1792
  add x20, x28, x20
  sub x14, x14, #1
  stp q25, q3, [x6]
  stp q28, q2, [x6, #32]
  zip2 v25.2d, v9.2d, v17.2d
  zip2 v3.2d, v1.2d, v20.2d
  stp q7, q10, [x6, #64]
  zip2 v28.2d, v19.2d, v6.2d
  zip2 v2.2d, v11.2d, v14.2d
  str x20, [sp, #24]
  zip2 v7.2d, v15.2d, v27.2d
  add x20, x28, #896
  str x14, [sp, #48]
  stp q25, q3, [x6, #96]
  stp d18, d23, [x20]
  stp d31, d12, [x20, #16]
  stp d8, d30, [x20, #32]
  stp d29, d16, [x20, #48]
  stp d24, d22, [x20, #64]
  stp d5, d0, [x20, #80]
  stp d9, d17, [x20, #96]
  stp d1, d20, [x20, #112]
  stp d19, d6, [x20, #128]
  stp d11, d14, [x20, #144]
  str d15, [x20, #160]
  stp q28, q2, [x6, #128]
  str d7, [x6, #160]
  cbz x14, Lfastpq_keccak_run3_v2_last
  ror x6, x21, #20
  ror x20, x2, #20
  stp x26, x6, [x28]
  ror x6, x30, #35
  stp x20, x29, [x28, #16]
  ror x20, x10, #44
  stp x17, x6, [x28, #32]
  ror x6, x1, #61
  stp x20, x6, [x28, #48]
  ror x20, x7, #19
  ror x6, x12, #2
  stp x20, x6, [x28, #64]
  ror x20, x0, #63
  ror x6, x27, #57
  stp x20, x6, [x28, #80]
  ror x20, x5, #38
  ror x6, x13, #56
  stp x20, x6, [x28, #96]
  ror x20, x9, #46
  ror x6, x11, #37
  stp x20, x6, [x28, #112]
  ror x20, x25, #28
  ror x6, x24, #54
  stp x20, x6, [x28, #128]
  ror x20, x8, #48
  ror x6, x15, #7
  stp x20, x6, [x28, #144]
  ror x20, x23, #1
  str x20, [x28, #160]
  b Lfastpq_keccak_run3_v2_block
Lfastpq_keccak_run3_v2_last:
  ror x21, x21, #20
  ror x2, x2, #20
  ror x30, x30, #35
  stp q18, q23, [x22, #208]
  ror x10, x10, #44
  ror x1, x1, #61
  ror x7, x7, #19
  stp x26, x21, [x28]
  ror x12, x12, #2
  ror x0, x0, #63
  ror x27, x27, #57
  stp x2, x29, [x28, #16]
  ror x5, x5, #38
  ror x13, x13, #56
  ror x9, x9, #46
  stp x17, x30, [x28, #32]
  ror x11, x11, #37
  ror x25, x25, #28
  ror x24, x24, #54
  stp x10, x1, [x28, #48]
  ror x8, x8, #48
  ror x15, x15, #7
  ror x23, x23, #1
  stp x7, x12, [x28, #64]
  ror x3, x3, #8
  ror x16, x16, #25
  ror x19, x19, #23
  stp x0, x27, [x28, #80]
  ror x4, x4, #62
  stp x5, x13, [x28, #96]
  stp x9, x11, [x28, #112]
  stp x25, x24, [x28, #128]
  stp x8, x15, [x28, #144]
  str x23, [x28, #160]
  stp q31, q12, [x22, #240]
  stp q8, q30, [x22, #272]
  stp q29, q16, [x22, #304]
  stp q24, q22, [x22, #336]
  stp q5, q0, [x22, #368]
  stp q9, q17, [x22, #400]
  stp q1, q20, [x22, #432]
  stp q19, q6, [x22, #464]
  stp q11, q14, [x22, #496]
  stp q15, q27, [x22, #528]
  stp q4, q26, [x22, #560]
  str q21, [x22, #592]
  stp x26, x21, [x22]
  stp x2, x29, [x22, #16]
  stp x17, x30, [x22, #32]
  stp x10, x1, [x22, #48]
  stp x7, x12, [x22, #64]
  stp x0, x27, [x22, #80]
  stp x5, x13, [x22, #96]
  stp x9, x11, [x22, #112]
  stp x25, x24, [x22, #128]
  stp x8, x15, [x22, #144]
  stp x23, x3, [x22, #160]
  stp x16, x19, [x22, #176]
  str x4, [x22, #192]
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
FASTP_END fastpq_keccak_run3_v2

FASTP_RODATA keccak_v2
  .p2align 6, 0
Lkeccak_v2_rounds01:
  .quad 0x0, 0x0, 0x1, 0x1, 0x8082, 0x1, 0x800000000000808a, 0x1
  .quad 0x8000000080008000, 0x1, 0x808b, 0x1, 0x80000001, 0x1, 0x8000000080008081, 0x1
  .quad 0x8000000000008009, 0x1, 0x8a, 0x1, 0x88, 0x1, 0x80008009, 0x1
  .quad 0x8000000a, 0x1, 0x8000808b, 0x1, 0x800000000000008b, 0x1, 0x8000000000008089, 0x1
  .quad 0x8000000000008003, 0x1, 0x8000000000008002, 0x1, 0x8000000000000080, 0x1, 0x800a, 0x1
  .quad 0x800000008000000a, 0x1, 0x8000000080008081, 0x1, 0x8000000000008080, 0x1, 0x80000001, 0x0
  .quad 0x8000000080008008, 0x0
  .p2align 6, 0
Lkeccak_v2_rounds11:
  .quad 0x0, 0x0, 0x0, 0x0, 0x1, 0x1, 0x1, 0x1
  .quad 0x8082, 0x8082, 0x8082, 0x1, 0x800000000000808a, 0x800000000000808a, 0x800000000000808a, 0x1
  .quad 0x8000000080008000, 0x8000000080008000, 0x8000000080008000, 0x1, 0x808b, 0x808b, 0x808b, 0x1
  .quad 0x80000001, 0x80000001, 0x80000001, 0x1, 0x8000000080008081, 0x8000000080008081, 0x8000000080008081, 0x1
  .quad 0x8000000000008009, 0x8000000000008009, 0x8000000000008009, 0x1, 0x8a, 0x8a, 0x8a, 0x1
  .quad 0x88, 0x88, 0x88, 0x1, 0x80008009, 0x80008009, 0x80008009, 0x1
  .quad 0x8000000a, 0x8000000a, 0x8000000a, 0x1, 0x8000808b, 0x8000808b, 0x8000808b, 0x1
  .quad 0x800000000000008b, 0x800000000000008b, 0x800000000000008b, 0x1, 0x8000000000008089, 0x8000000000008089, 0x8000000000008089, 0x1
  .quad 0x8000000000008003, 0x8000000000008003, 0x8000000000008003, 0x1, 0x8000000000008002, 0x8000000000008002, 0x8000000000008002, 0x1
  .quad 0x8000000000000080, 0x8000000000000080, 0x8000000000000080, 0x1, 0x800a, 0x800a, 0x800a, 0x1
  .quad 0x800000008000000a, 0x800000008000000a, 0x800000008000000a, 0x1, 0x8000000080008081, 0x8000000080008081, 0x8000000080008081, 0x1
  .quad 0x8000000000008080, 0x8000000000008080, 0x8000000000008080, 0x1, 0x80000001, 0x80000001, 0x80000001, 0x0
  .quad 0x8000000080008008, 0x8000000080008008, 0x8000000080008008, 0x0
FASTP_TEXT
