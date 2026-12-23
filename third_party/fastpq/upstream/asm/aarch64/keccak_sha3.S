#include "fastp_asm_a64.h"
/* Written by gen/main.py.
 * The Keccak pool. */

FASTP_TEXT
  .arch_extension sha3

FASTP_TEXT fastpq_keccak_absorb_sha3
/* one136 and one168 continue here, with the size of a block in x3. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_absorb_sha3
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
  stp x0, x1, [sp, #16]
  ldp x17, x5, [x0]
  ldp x9, x13, [x0, #16]
  ldp x26, x27, [x0, #32]
  ldp x8, x14, [x0, #48]
  ldp x29, x15, [x0, #64]
  ldp x24, x1, [x0, #80]
  ldp x11, x12, [x0, #96]
  ldp x23, x28, [x0, #112]
  ldp x19, x7, [x0, #128]
  ldp x10, x21, [x0, #144]
  ldp x20, x16, [x0, #160]
  ldp x25, x4, [x0, #176]
  ldr x22, [x0, #192]
  ror x5, x5, #44
  stp x2, x3, [sp, #48]
  ror x9, x9, #44
  ror x27, x27, #29
  ldr x2, [sp, #24]
  ror x8, x8, #20
  ror x14, x14, #3
  ror x29, x29, #45
  ror x15, x15, #62
  ror x24, x24, #1
  ror x1, x1, #7
  ror x11, x11, #26
  ror x12, x12, #8
  ror x23, x23, #18
  ror x28, x28, #27
  ror x19, x19, #36
  ror x7, x7, #10
  ldr x30, [sp, #56]
  ror x10, x10, #16
  ror x21, x21, #57
  ror x20, x20, #63
  ror x16, x16, #56
  ror x25, x25, #39
  ror x4, x4, #41
  ror x22, x22, #2
Lfastpq_keccak_absorb_sha3_block:
  tbz x30, #5, Lfastpq_keccak_absorb_sha3_short
  ldp x0, x3, [x2, #136]
  eor x7, x7, x0, ror #10
  eor x10, x10, x3, ror #16
  ldp x0, x3, [x2, #152]
  eor x21, x21, x0, ror #57
  eor x20, x20, x3, ror #63
Lfastpq_keccak_absorb_sha3_short:
  FASTP_ADR x0, Lkeccak_sha3_rounds01
  add x30, x2, x30
  str x0, [sp, #8]
  ldp x0, x3, [x2]
  str x30, [sp, #24]
  eor x30, x17, x0
  eor x17, x5, x3, ror #44
  ldp x0, x3, [x2, #16]
  eor x9, x9, x0, ror #44
  eor x13, x13, x3
  ldp x0, x3, [x2, #32]
  eor x26, x26, x0
  eor x27, x27, x3, ror #29
  ldp x0, x3, [x2, #48]
  eor x8, x8, x0, ror #20
  eor x14, x14, x3, ror #3
  ldp x0, x3, [x2, #64]
  eor x6, x29, x0, ror #45
  eor x15, x15, x3, ror #62
  ldp x0, x3, [x2, #80]
  eor x24, x24, x0, ror #1
  eor x29, x1, x3, ror #7
  ldp x0, x3, [x2, #96]
  eor x11, x11, x0, ror #26
  eor x12, x12, x3, ror #8
  ldp x0, x3, [x2, #112]
  eor x1, x23, x0, ror #18
  ldr x0, [x2, #128]
  eor x28, x28, x3, ror #27
  eor x19, x19, x0, ror #36
  str x26, [sp]
  eor x0, x26, x15, ror #2
  eor x5, x13, x6, ror #19
  eor x23, x5, x4, ror #23
  eor x5, x0, x22, ror #62
  eor x3, x8, x17, ror #40
  eor x2, x3, x16, ror #28
  eor x0, x2, x19, ror #48
  eor x26, x23, x10, ror #48
  eor x23, x5, x21, ror #7
  eor x2, x23, x1, ror #46
  eor x5, x0, x29, ror #13
  eor x23, x14, x25, ror #28
  b Lfastpq_keccak_absorb_sha3_second
  .p2align 6
Lfastpq_keccak_absorb_sha3_first:
  eor x10, x15, x26, ror #62
  eor x12, x17, x13, ror #57
  eor x29, x29, x6, ror #56
  eor x17, x21, x5, ror #43
  eor x12, x12, x9, ror #23
  eor x5, x29, x5, ror #45
  eor x10, x10, x3, ror #28
  eor x10, x30, x10, ror #37
  eor x12, x12, x19, ror #41
  eor x24, x5, x24, ror #62
  eor x10, x10, x14, ror #63
  eor x21, x21, x12, ror #62
  eor x12, x10, x12, ror #60
  eor x10, x29, x10, ror #63
  eor x29, x12, x7, ror #8
  eor x27, x21, x27, ror #1
  eor x7, x12, x20, ror #57
  eor x20, x5, x9, ror #21
  eor x19, x5, x19, ror #39
  eor x9, x10, x16, ror #62
  eor x22, x21, x22, ror #49
  eor x16, x12, x11, ror #44
  eor x11, x17, x3, ror #1
  eor x14, x17, x14, ror #63
  eor x3, x21, x6, ror #57
  eor x2, x10, x2, ror #7
  eor x23, x21, x23, ror #20
  eor x21, x21, x1, ror #24
  eor x30, x17, x30
  eor x1, x17, x26, ror #35
  eor x26, x17, x15, ror #37
  eor x15, x5, x8, ror #26
  orn x17, x30, x16, ror #20
  bic x6, x22, x19, ror #42
  bic x8, x30, x9, ror #50
  eor x28, x10, x28, ror #2
  eor x0, x12, x0, ror #20
  eor x25, x12, x25, ror #28
  eor x5, x5, x13, ror #55
  eon x12, x17, x9, ror #50
  eor x13, x8, x22, ror #42
  bic x9, x9, x22, ror #56
  eor x17, x16, x6, ror #22
  bic x6, x27, x15, ror #31
  bic x8, x25, x14, ror #42
  eor x4, x10, x4, ror #46
  bic x22, x28, x27, ror #55
  eor x8, x28, x8, ror #39
  bic x28, x14, x28, ror #47
  eor x27, x27, x28, ror #26
  bic x28, x19, x16
  eor x6, x25, x6, ror #16
  bic x16, x15, x25, ror #17
  bic x25, x29, x26, ror #25
  eor x25, x4, x25, ror #37
  eor x15, x15, x22, ror #42
  eor x9, x19, x9, ror #30
  bic x19, x5, x7, ror #6
  bic x22, x21, x5, ror #41
  eor x30, x30, x28, ror #20
  ldr x28, [sp]
  eor x10, x10, x28
  eor x14, x14, x16, ror #5
  bic x16, x26, x4, ror #2
  bic x28, x7, x1, ror #38
  eor x19, x1, x19, ror #20
  eor x28, x10, x28, ror #17
  eor x7, x7, x22, ror #17
  bic x22, x1, x10, ror #9
  bic x1, x20, x29, ror #61
  bic x10, x10, x21, ror #34
  eor x21, x21, x22, ror #21
  bic x22, x23, x20, ror #57
  str x12, [sp]
  eor x22, x29, x22, ror #10
  eor x10, x5, x10, ror #53
  eor x5, x12, x15, ror #2
  bic x12, x4, x23, ror #47
  eor x4, x26, x1, ror #42
  bic x1, x24, x0, ror #6
  eor x29, x13, x6, ror #19
  eor x20, x20, x12, ror #24
  eor x16, x23, x16, ror #15
  eor x26, x29, x4, ror #23
  eor x23, x5, x22, ror #62
  eor x5, x8, x17, ror #40
  bic x29, x2, x3, ror #46
  bic x12, x0, x11, ror #47
  eor x29, x24, x29, ror #63
  eor x5, x5, x16, ror #28
  eor x1, x11, x1, ror #11
  eor x5, x5, x19, ror #48
  eor x26, x26, x10, ror #48
  eor x23, x23, x21, ror #7
  bic x11, x11, x2, ror #10
  eor x12, x2, x12, ror #7
  bic x24, x3, x24, ror #19
  eor x2, x23, x1, ror #46
  eor x11, x3, x11, ror #8
  eor x5, x5, x29, ror #13
  ldr x3, [sp, #8]
  eor x24, x0, x24, ror #39
  eor x23, x14, x25, ror #28
  ldr x3, [x3]
  eor x30, x30, x3
Lfastpq_keccak_absorb_sha3_second:
  eor x3, x28, x27, ror #62
  eor x23, x23, x7, ror #57
  eor x26, x26, x12, ror #56
  eor x0, x2, x5, ror #43
  eor x23, x23, x9, ror #23
  eor x5, x26, x5, ror #45
  eor x3, x3, x20, ror #28
  eor x3, x30, x3, ror #37
  eor x23, x23, x11, ror #41
  eor x14, x5, x14, ror #62
  eor x3, x3, x24, ror #63
  eor x2, x2, x23, ror #62
  eor x23, x3, x23, ror #60
  eor x3, x26, x3, ror #63
  eor x16, x23, x16, ror #8
  eor x26, x2, x13, ror #1
  eor x13, x23, x29, ror #57
  eor x29, x5, x9, ror #21
  eor x9, x5, x11, ror #39
  eor x22, x3, x22, ror #62
  eor x11, x2, x10, ror #49
  eor x8, x23, x8, ror #44
  eor x10, x0, x20, ror #1
  eor x24, x0, x24, ror #63
  eor x12, x2, x12, ror #57
  eor x21, x3, x21, ror #7
  eor x6, x2, x6, ror #20
  eor x2, x2, x4, ror #24
  eor x30, x0, x30
  eor x4, x0, x27, ror #35
  eor x20, x0, x28, ror #37
  eor x28, x5, x25, ror #26
  orn x27, x30, x8, ror #20
  bic x25, x11, x9, ror #42
  bic x0, x30, x22, ror #50
  eor x15, x3, x15, ror #2
  eor x17, x23, x17, ror #20
  eor x19, x23, x19, ror #28
  eor x7, x5, x7, ror #55
  eon x5, x27, x22, ror #50
  eor x27, x0, x11, ror #42
  bic x22, x22, x11, ror #56
  eor x0, x8, x25, ror #22
  bic x23, x26, x28, ror #31
  bic x11, x19, x24, ror #42
  eor x1, x3, x1, ror #46
  bic x25, x15, x26, ror #55
  eor x11, x15, x11, ror #39
  bic x15, x24, x15, ror #47
  eor x26, x26, x15, ror #26
  bic x15, x9, x8
  eor x23, x19, x23, ror #16
  bic x19, x28, x19, ror #17
  bic x8, x16, x20, ror #25
  eor x8, x1, x8, ror #37
  eor x28, x28, x25, ror #42
  eor x9, x9, x22, ror #30
  bic x25, x7, x13, ror #6
  bic x22, x2, x7, ror #41
  eor x30, x30, x15, ror #20
  ldr x15, [sp]
  eor x3, x3, x15
  eor x24, x24, x19, ror #5
  bic x19, x20, x1, ror #2
  bic x15, x13, x4, ror #38
  eor x25, x4, x25, ror #20
  eor x15, x3, x15, ror #17
  eor x13, x13, x22, ror #17
  bic x22, x4, x3, ror #9
  bic x4, x29, x16, ror #61
  bic x3, x3, x2, ror #34
  eor x2, x2, x22, ror #21
  bic x22, x6, x29, ror #57
  str x5, [sp]
  eor x16, x16, x22, ror #10
  eor x22, x7, x3, ror #53
  eor x5, x5, x28, ror #2
  bic x7, x1, x6, ror #47
  eor x1, x20, x4, ror #42
  bic x4, x14, x17, ror #6
  eor x20, x27, x23, ror #19
  eor x3, x29, x7, ror #24
  eor x7, x6, x19, ror #15
  eor x29, x20, x1, ror #23
  eor x19, x5, x16, ror #62
  eor x5, x11, x0, ror #40
  bic x20, x21, x12, ror #46
  bic x6, x17, x10, ror #47
  eor x20, x14, x20, ror #63
  eor x5, x5, x7, ror #28
  eor x4, x10, x4, ror #11
  eor x5, x5, x25, ror #48
  eor x29, x29, x22, ror #48
  eor x19, x19, x2, ror #7
  bic x10, x10, x21, ror #10
  eor x6, x21, x6, ror #7
  bic x14, x12, x14, ror #19
  eor x21, x19, x4, ror #46
  eor x19, x12, x10, ror #8
  eor x5, x5, x20, ror #13
  ldr x10, [sp, #8]
  eor x14, x17, x14, ror #39
  ldr x12, [x10, #24]
  add x17, x10, #32
  str x17, [sp, #8]
  eor x17, x24, x8, ror #28
  ldr x10, [x10, #16]
  eor x30, x30, x10
  cbnz x12, Lfastpq_keccak_absorb_sha3_first
  eor x10, x15, x26, ror #62
  eor x12, x17, x13, ror #57
  eor x17, x29, x6, ror #56
  eor x29, x21, x5, ror #43
  eor x12, x12, x9, ror #23
  eor x5, x17, x5, ror #45
  eor x10, x10, x3, ror #28
  eor x10, x30, x10, ror #37
  eor x12, x12, x19, ror #41
  eor x24, x5, x24, ror #62
  eor x10, x10, x14, ror #63
  eor x21, x21, x12, ror #62
  eor x12, x10, x12, ror #60
  eor x17, x17, x10, ror #63
  eor x10, x12, x7, ror #8
  eor x27, x21, x27, ror #1
  eor x7, x12, x20, ror #57
  eor x20, x5, x9, ror #21
  eor x19, x5, x19, ror #39
  eor x9, x17, x16, ror #62
  eor x22, x21, x22, ror #49
  eor x16, x12, x11, ror #44
  eor x3, x29, x3, ror #1
  eor x14, x29, x14, ror #63
  eor x11, x21, x6, ror #57
  eor x2, x17, x2, ror #7
  eor x23, x21, x23, ror #20
  eor x21, x21, x1, ror #24
  eor x30, x29, x30
  eor x6, x29, x26, ror #35
  eor x1, x29, x15, ror #37
  eor x15, x5, x8, ror #26
  orn x26, x30, x16, ror #20
  bic x29, x22, x19, ror #42
  bic x8, x30, x9, ror #50
  eor x28, x17, x28, ror #2
  eor x0, x12, x0, ror #20
  eor x25, x12, x25, ror #28
  eor x12, x5, x13, ror #55
  eon x26, x26, x9, ror #50
  eor x13, x8, x22, ror #42
  bic x22, x9, x22, ror #56
  eor x5, x16, x29, ror #22
  bic x29, x27, x15, ror #31
  bic x8, x25, x14, ror #42
  eor x4, x17, x4, ror #46
  bic x9, x28, x27, ror #55
  eor x8, x28, x8, ror #39
  bic x28, x14, x28, ror #47
  eor x27, x27, x28, ror #26
  bic x16, x19, x16
  eor x29, x25, x29, ror #16
  bic x28, x15, x25, ror #17
  bic x25, x10, x1, ror #25
  eor x25, x4, x25, ror #37
  eor x15, x15, x9, ror #42
  eor x9, x19, x22, ror #30
  bic x19, x12, x7, ror #6
  bic x22, x21, x12, ror #41
  eor x30, x30, x16, ror #20
  ldr x16, [sp]
  eor x17, x17, x16
  eor x14, x14, x28, ror #5
  bic x16, x1, x4, ror #2
  bic x28, x7, x6, ror #38
  eor x19, x6, x19, ror #20
  eor x28, x17, x28, ror #17
  eor x7, x7, x22, ror #17
  bic x22, x6, x17, ror #9
  bic x6, x20, x10, ror #61
  bic x17, x17, x21, ror #34
  eor x21, x21, x22, ror #21
  bic x22, x23, x20, ror #57
  eor x22, x10, x22, ror #10
  eor x10, x12, x17, ror #53
  bic x17, x4, x23, ror #47
  eor x4, x1, x6, ror #42
  bic x6, x24, x0, ror #6
  eor x20, x20, x17, ror #24
  eor x16, x23, x16, ror #15
  bic x12, x2, x11, ror #46
  bic x17, x0, x3, ror #47
  eor x1, x24, x12, ror #63
  eor x23, x3, x6, ror #11
  bic x3, x3, x2, ror #10
  eor x12, x2, x17, ror #7
  bic x6, x11, x24, ror #19
  eor x11, x11, x3, ror #8
  ldr x2, [sp, #8]
  eor x24, x0, x6, ror #39
  ldr x17, [x2]
  eor x17, x30, x17
  ldp x6, x30, [sp, #48]
  ldp x0, x2, [sp, #16]
  sub x6, x6, #1
  str x6, [sp, #48]
  cbnz x6, Lfastpq_keccak_absorb_sha3_block
  ror x5, x5, #20
  ror x9, x9, #20
  ror x27, x27, #35
  ror x8, x8, #44
  ror x14, x14, #61
  ror x29, x29, #19
  stp x17, x5, [x0]
  ror x15, x15, #2
  ror x24, x24, #63
  ror x1, x1, #57
  stp x9, x13, [x0, #16]
  ror x11, x11, #38
  ror x12, x12, #56
  ror x23, x23, #46
  stp x26, x27, [x0, #32]
  ror x28, x28, #37
  ror x19, x19, #28
  ror x7, x7, #54
  stp x8, x14, [x0, #48]
  ror x10, x10, #48
  ror x21, x21, #7
  ror x20, x20, #1
  stp x29, x15, [x0, #64]
  ror x16, x16, #8
  ror x25, x25, #25
  ror x4, x4, #23
  stp x24, x1, [x0, #80]
  ror x22, x22, #62
  stp x11, x12, [x0, #96]
  stp x23, x28, [x0, #112]
  stp x19, x7, [x0, #128]
  stp x10, x21, [x0, #144]
  stp x20, x16, [x0, #160]
  stp x25, x4, [x0, #176]
  str x22, [x0, #192]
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
FASTP_END fastpq_keccak_absorb_sha3

FASTP_TEXT fastpq_keccak_one136_sha3
/* Adds x2 blocks of 136 bytes at x1 to the 25 words at x0, permuting after each. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_one136_sha3
  movz x3, #136
  b fastpq_keccak_absorb_sha3
FASTP_END fastpq_keccak_one136_sha3

FASTP_TEXT fastpq_keccak_one168_sha3
/* Adds x2 blocks of 168 bytes at x1 to the 25 words at x0, permuting after each. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_one168_sha3
  movz x3, #168
  b fastpq_keccak_absorb_sha3
FASTP_END fastpq_keccak_one168_sha3

FASTP_TEXT fastpq_keccak_run3_sha3
/* run3 of c/machine.h. Slot 0 is the first 25 words at x0, the other two are interleaved word by word in 50 words from x0 + 208 on. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_run3_sha3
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
  mov x25, x0
  stp x0, x1, [sp, #16]
  stp x2, x3, [sp, #32]
  stp x4, x5, [sp, #48]
  ldp q0, q26, [x0, #208]
  ldp q8, q28, [x0, #240]
  ldp q17, q1, [x0, #272]
  ldp q22, q6, [x0, #304]
  ldp q21, q19, [x0, #336]
  ldp q29, q31, [x0, #368]
  ldp q12, q15, [x0, #400]
  ldp q5, q27, [x0, #432]
  ldp q9, q10, [x0, #464]
  ldp q23, q3, [x0, #496]
  ldp q4, q7, [x0, #528]
  ldp q2, q20, [x0, #560]
  ldr q30, [x0, #592]
  ldp x27, x15, [x25]
  ldp x0, x30, [x25, #16]
  ldp x12, x20, [x25, #32]
  ldp x28, x22, [x25, #48]
  ldp x5, x26, [x25, #64]
  ldp x6, x29, [x25, #80]
  ldp x9, x17, [x25, #96]
  ldp x7, x2, [x25, #112]
  ldp x3, x21, [x25, #128]
  ldp x8, x11, [x25, #144]
  ldp x16, x24, [x25, #160]
  ldp x19, x23, [x25, #176]
  ldr x4, [x25, #192]
  ror x15, x15, #44
  ror x0, x0, #44
  ror x20, x20, #29
  ror x28, x28, #20
  ror x22, x22, #3
  ror x5, x5, #45
  ror x26, x26, #62
  ror x6, x6, #1
  ror x29, x29, #7
  ror x9, x9, #26
  ror x17, x17, #8
  ror x7, x7, #18
  ror x2, x2, #27
  ror x3, x3, #36
  ror x21, x21, #10
  ror x8, x8, #16
  ror x11, x11, #57
  ror x16, x16, #63
  ror x24, x24, #56
  ror x19, x19, #39
  ror x23, x23, #41
  ror x4, x4, #2
Lfastpq_keccak_run3_sha3_block:
  ldp x10, x1, [sp, #32]
  FASTP_ADR x13, Lkeccak_sha3_rounds11
  str x13, [sp, #8]
  add x25, x10, #136
  add x14, x1, #136
  ldp d14, d18, [x1]
  stp x25, x14, [sp, #32]
  ldp x25, x14, [x10]
  eor v25.16b, v0.16b, v14.16b
  eor v13.16b, v26.16b, v18.16b
  ldp d14, d18, [x1, #16]
  eor x27, x27, x25
  eor x15, x15, x14, ror #44
  ldp x25, x14, [x10, #16]
  eor v8.16b, v8.16b, v14.16b
  eor v28.16b, v28.16b, v18.16b
  ldp d14, d18, [x1, #32]
  eor x13, x0, x25, ror #44
  eor x30, x30, x14
  ldp x25, x14, [x10, #32]
  eor v16.16b, v17.16b, v14.16b
  eor v0.16b, v1.16b, v18.16b
  ldp d14, d18, [x1, #48]
  eor x12, x12, x25
  eor x0, x20, x14, ror #29
  ldp x25, x14, [x10, #48]
  eor v17.16b, v22.16b, v14.16b
  eor v6.16b, v6.16b, v18.16b
  ldp d14, d18, [x1, #64]
  eor x28, x28, x25, ror #20
  eor x20, x22, x14, ror #3
  ldp x25, x14, [x10, #64]
  eor v11.16b, v21.16b, v14.16b
  eor v21.16b, v19.16b, v18.16b
  ldp d14, d18, [x1, #80]
  eor x5, x5, x25, ror #45
  eor x26, x26, x14, ror #62
  ldp x25, x14, [x10, #80]
  eor v22.16b, v29.16b, v14.16b
  eor v19.16b, v31.16b, v18.16b
  ldp d14, d18, [x1, #96]
  eor x22, x6, x25, ror #1
  eor x29, x29, x14, ror #7
  ldp x25, x14, [x10, #96]
  eor v12.16b, v12.16b, v14.16b
  eor v26.16b, v15.16b, v18.16b
  ldp d14, d18, [x1, #112]
  eor x6, x9, x25, ror #26
  eor x9, x17, x14, ror #8
  ldp x25, x14, [x10, #112]
  eor v5.16b, v5.16b, v14.16b
  ldr d14, [x1, #128]
  eor v29.16b, v27.16b, v18.16b
  eor x7, x7, x25, ror #18
  ldr x25, [x10, #128]
  eor x1, x2, x14, ror #27
  eor v9.16b, v9.16b, v14.16b
  eor x3, x3, x25, ror #36
  str x4, [sp]
  eor v31.16b, v21.16b, v16.16b
  eor x17, x12, x4, ror #62
  eor3 v27.16b, v13.16b, v17.16b, v7.16b
  eor v15.16b, v31.16b, v30.16b
  eor x2, x17, x26, ror #2
  eor x2, x2, x7, ror #46
  eor3 v27.16b, v27.16b, v19.16b, v9.16b
  eor3 v31.16b, v23.16b, v11.16b, v26.16b
  eor v1.16b, v6.16b, v8.16b
  eor x10, x20, x13, ror #23
  eor v18.16b, v1.16b, v10.16b
  eor x14, x3, x15, ror #56
  eor x17, x23, x9, ror #33
  eor3 v31.16b, v31.16b, v20.16b, v28.16b
  eor x25, x17, x8, ror #25
  eor3 v24.16b, v15.16b, v3.16b, v5.16b
  eor v14.16b, v29.16b, v4.16b
  eor v18.16b, v18.16b, v12.16b
  rax1 v1.2d, v27.2d, v31.2d
  eor x17, x10, x19, ror #28
  eor x25, x30, x25, ror #23
  rax1 v15.2d, v24.2d, v27.2d
  eor x10, x14, x24, ror #44
  eor x14, x17, x21, ror #57
  eor v14.16b, v14.16b, v0.16b
  eor v14.16b, v14.16b, v22.16b
  eor x14, x14, x6, ror #41
  eor x4, x25, x5, ror #19
  eor v27.16b, v18.16b, v2.16b
  xar v18.2d, v2.2d, v1.2d, #3
  xar v0.2d, v0.2d, v15.2d, #28
  eor x10, x10, x28, ror #16
  eor v14.16b, v14.16b, v25.16b
  xar v2.2d, v4.2d, v15.2d, #46
  add v4.2d, v24.2d, v24.2d
  b Lfastpq_keccak_run3_sha3_second
  .p2align 6
Lfastpq_keccak_run3_sha3_first:
  eor v19.16b, v1.16b, v19.16b
  eor x7, x30, x14, ror #35
  eor x2, x2, x27, ror #7
  sri v6.2d, v26.2d, #63
  eor x10, x7, x19, ror #37
  add v26.2d, v16.2d, v16.2d
  eor x7, x10, x9, ror #1
  sri v26.2d, v16.2d, #63
  eor x10, x2, x0, ror #62
  eor x25, x25, x11, ror #29
  rax1 v22.2d, v22.2d, v18.2d
  xar v17.2d, v17.2d, v22.2d, #44
  eor v6.16b, v16.16b, v6.16b
  eor x2, x2, x25, ror #27
  eor v25.16b, v22.16b, v25.16b
  xar v30.2d, v30.2d, v6.2d, #36
  eor v18.16b, v18.16b, v26.16b
  eor v16.16b, v18.16b, v31.16b
  eor v26.16b, v3.16b, v9.16b
  eor x9, x2, x9, ror #1
  eor x7, x7, x20, ror #63
  eor x25, x17, x25, ror #29
  eor x24, x10, x24, ror #49
  eor x23, x25, x23, ror #21
  eor x17, x17, x7, ror #63
  eor x20, x2, x20, ror #63
  eor x3, x10, x3, ror #20
  xar v31.2d, v13.2d, v18.2d, #63
  shl v13.2d, v19.2d, #43
  xar v9.2d, v23.2d, v3.2d, #61
  eor v23.16b, v3.16b, v7.16b
  xar v3.2d, v10.2d, v6.2d, #43
  eor x0, x7, x0, ror #60
  xar v29.2d, v29.2d, v18.2d, #19
  eor x21, x0, x21, ror #8
  eor x8, x25, x8, ror #55
  eor x12, x17, x12, ror #2
  eor v10.16b, v6.16b, v27.16b
  eor x7, x17, x29, ror #46
  xar v27.2d, v24.2d, v6.2d, #39
  shl v24.2d, v26.2d, #41
  eor v12.16b, v18.16b, v12.16b
  eor x29, x0, x11, ror #57
  eor x11, x10, x13, ror #24
  xar v5.2d, v5.2d, v1.2d, #49
  sri v13.2d, v19.2d, #21
  eor v19.16b, v1.16b, v28.16b
  shl v28.2d, v12.2d, #44
  eor x13, x25, x6, ror #39
  eor v1.16b, v1.16b, v4.16b
  eor x6, x10, x16, ror #57
  eor v20.16b, v22.16b, v20.16b
  shl v4.2d, v25.2d, #14
  sri v28.2d, v12.2d, #20
  bic x16, x7, x3, ror #47
  sri v4.2d, v25.2d, #50
  eor x19, x2, x19, ror #37
  xar v2.2d, v2.2d, v18.2d, #54
  xar v25.2d, v21.2d, v22.2d, #37
  eor x30, x2, x30
  xar v18.2d, v11.2d, v22.2d, #25
  eor x14, x2, x14, ror #35
  shl v12.2d, v10.2d, #55
  shl v22.2d, v19.2d, #62
  eor x5, x0, x5, ror #28
  sri v12.2d, v10.2d, #9
  bcax v11.16b, v29.16b, v30.16b, v8.16b
  eor x22, x25, x22, ror #62
  eor x2, x25, x1, ror #26
  eor x16, x23, x16, ror #24
  bic v7.16b, v9.16b, v17.16b
  eor x25, x0, x28, ror #20
  eor x1, x17, x26
  eor x4, x10, x4, ror #1
  bic x26, x12, x4, ror #55
  shl v10.2d, v20.2d, #8
  bic x10, x3, x23, ror #57
  bic v21.16b, v17.16b, v30.16b
  eor x26, x2, x26, ror #42
  eor x15, x0, x15, ror #44
  sri v24.2d, v26.2d, #23
  sri v10.2d, v20.2d, #56
  xar v26.2d, v14.2d, v6.2d, #8
  bic x28, x5, x20, ror #42
  bic x0, x4, x2, ror #31
  bic x23, x23, x21, ror #61
  eor x28, x12, x28, ror #39
  sri v22.2d, v19.2d, #2
  eor x23, x19, x23, ror #42
  bic x2, x2, x5, ror #17
  bic x12, x20, x12, ror #47
  eor v21.16b, v8.16b, v21.16b
  eor x5, x5, x0, ror #16
  shl v20.2d, v16.2d, #2
  shl v19.2d, v1.2d, #6
  eor x20, x20, x2, ror #5
  eor x0, x4, x12, ror #26
  ldr x2, [sp]
  bic x4, x24, x13, ror #42
  eor x12, x17, x2, ror #62
  bcax v6.16b, v9.16b, v8.16b, v29.16b
  eor v14.16b, v30.16b, v7.16b
  bic x2, x21, x19, ror #25
  sri v19.2d, v1.2d, #58
  eor x10, x21, x10, ror #10
  eor x17, x17, x27, ror #7
  sri v20.2d, v16.2d, #62
  bcax v8.16b, v13.16b, v4.16b, v3.16b
  str x10, [sp]
  bic x27, x13, x15
  bic v16.16b, v29.16b, v9.16b
  bic v30.16b, v13.16b, v28.16b
  bic v9.16b, v5.16b, v2.16b
  orn x21, x30, x15, ror #20
  bic v7.16b, v24.16b, v18.16b
  bic v1.16b, v2.16b, v0.16b
  eor x15, x15, x4, ror #22
  bic v29.16b, v28.16b, v23.16b
  bcax v13.16b, v28.16b, v3.16b, v13.16b
  eor v17.16b, v17.16b, v16.16b
  eor v9.16b, v0.16b, v9.16b
  bic x4, x19, x7, ror #2
  eor x19, x7, x2, ror #37
  eor v16.16b, v4.16b, v29.16b
  eor x7, x30, x27, ror #20
  bic x30, x30, x12, ror #50
  bic x2, x12, x24, ror #56
  bic v28.16b, v23.16b, v4.16b
  eor v29.16b, v25.16b, v1.16b
  bcax v4.16b, v22.16b, v18.16b, v12.16b
  eor v28.16b, v3.16b, v28.16b
  eor x13, x13, x2, ror #30
  bic x27, x14, x1, ror #9
  bic x2, x8, x29, ror #6
  eon x12, x21, x12, ror #50
  eor x30, x30, x24, ror #42
  bic v3.16b, v0.16b, v25.16b
  eor v0.16b, v23.16b, v30.16b
  bic v23.16b, v25.16b, v26.16b
  bic v25.16b, v27.16b, v19.16b
  bic x24, x11, x8, ror #41
  bic x21, x1, x11, ror #34
  eor x8, x8, x21, ror #53
  bic v1.16b, v26.16b, v5.16b
  eor x21, x29, x24, ror #17
  bcax v30.16b, v20.16b, v12.16b, v22.16b
  eor x24, x3, x4, ror #15
  ldr x4, [sp, #8]
  eor v7.16b, v12.16b, v7.16b
  eor v23.16b, v5.16b, v23.16b
  bic v12.16b, v15.16b, v10.16b
  eor x3, x14, x2, ror #20
  bcax v5.16b, v15.16b, v19.16b, v31.16b
  eor v3.16b, v26.16b, v3.16b
  bic x2, x17, x6, ror #46
  bic v26.16b, v31.16b, v15.16b
  bcax v19.16b, v19.16b, v10.16b, v27.16b
  eor v26.16b, v10.16b, v26.16b
  eor v15.16b, v21.16b, v16.16b
  eor x11, x11, x27, ror #21
  ldr x27, [x4, #16]
  bic v22.16b, v22.16b, v20.16b
  eor x10, x12, x10, ror #62
  eor v10.16b, v2.16b, v1.16b
  eor3 v1.16b, v13.16b, v17.16b, v7.16b
  eor v2.16b, v15.16b, v30.16b
  eor x27, x7, x27
  bic x7, x22, x25, ror #6
  eor v12.16b, v27.16b, v12.16b
  eor x7, x9, x7, ror #11
  bic x14, x29, x14, ror #38
  bic v27.16b, v20.16b, v24.16b
  eor x29, x22, x2, ror #63
  eor x2, x10, x26, ror #2
  bic x10, x9, x17, ror #10
  eor v20.16b, v24.16b, v22.16b
  eor x2, x2, x7, ror #46
  eor x1, x1, x14, ror #17
  eor3 v15.16b, v1.16b, v19.16b, v9.16b
  eor3 v24.16b, v23.16b, v11.16b, v26.16b
  bic x9, x25, x9, ror #47
  bic x22, x6, x22, ror #19
  eor v22.16b, v6.16b, v8.16b
  eor x14, x20, x13, ror #23
  eor x9, x17, x9, ror #7
  eor v1.16b, v22.16b, v10.16b
  eor v22.16b, v31.16b, v25.16b
  eor x6, x6, x10, ror #8
  eor x10, x3, x15, ror #56
  ldr q25, [x4]
  eor x4, x23, x9, ror #33
  eor3 v31.16b, v24.16b, v20.16b, v28.16b
  eor x17, x4, x8, ror #25
  eor3 v24.16b, v2.16b, v3.16b, v5.16b
  eor v2.16b, v29.16b, v4.16b
  eor v18.16b, v18.16b, v27.16b
  eor v27.16b, v1.16b, v12.16b
  rax1 v1.2d, v15.2d, v31.2d
  eor x22, x25, x22, ror #39
  eor x4, x14, x19, ror #28
  eor x25, x30, x17, ror #23
  rax1 v15.2d, v24.2d, v15.2d
  eor x10, x10, x24, ror #44
  eor x4, x4, x21, ror #57
  eor v2.16b, v2.16b, v14.16b
  eor v2.16b, v2.16b, v22.16b
  eor x14, x4, x6, ror #41
  eor x4, x25, x5, ror #19
  eor v27.16b, v27.16b, v18.16b
  xar v18.2d, v18.2d, v1.2d, #3
  eor v25.16b, v0.16b, v25.16b
  xar v0.2d, v14.2d, v15.2d, #28
  eor x10, x10, x28, ror #16
  eor v14.16b, v2.16b, v25.16b
  xar v2.2d, v4.2d, v15.2d, #46
  add v4.2d, v24.2d, v24.2d
Lfastpq_keccak_run3_sha3_second:
  eor v12.16b, v1.16b, v12.16b
  eor x25, x27, x0, ror #35
  eor x2, x2, x11, ror #7
  sri v4.2d, v24.2d, #63
  eor x17, x25, x1, ror #37
  add v24.2d, v27.2d, v27.2d
  eor x25, x17, x16, ror #1
  sri v24.2d, v27.2d, #63
  eor x17, x2, x14, ror #62
  eor x10, x10, x29, ror #29
  rax1 v31.2d, v31.2d, v14.2d
  xar v21.2d, v21.2d, v31.2d, #44
  eor v4.16b, v27.16b, v4.16b
  eor x2, x2, x10, ror #27
  eor v27.16b, v31.16b, v30.16b
  xar v28.2d, v28.2d, v4.2d, #36
  eor v24.16b, v14.16b, v24.16b
  eor v30.16b, v24.16b, v7.16b
  eor v14.16b, v15.16b, v29.16b
  eor x16, x2, x16, ror #1
  eor x25, x25, x22, ror #63
  eor x10, x4, x10, ror #29
  eor x8, x17, x8, ror #49
  eor x13, x10, x13, ror #21
  eor x4, x4, x25, ror #63
  eor x22, x2, x22, ror #63
  eor x5, x17, x5, ror #20
  xar v7.2d, v13.2d, v24.2d, #63
  shl v13.2d, v12.2d, #43
  xar v29.2d, v22.2d, v15.2d, #61
  eor v22.16b, v15.16b, v25.16b
  xar v15.2d, v23.2d, v4.2d, #43
  eor x14, x25, x14, ror #60
  xar v9.2d, v9.2d, v24.2d, #19
  eor x25, x14, x24, ror #8
  eor x24, x10, x21, ror #55
  eor x26, x4, x26, ror #2
  eor v25.16b, v4.16b, v11.16b
  eor x21, x4, x7, ror #46
  xar v23.2d, v26.2d, v4.2d, #39
  shl v26.2d, v14.2d, #41
  eor v11.16b, v24.16b, v17.16b
  eor x7, x14, x29, ror #57
  eor x29, x17, x23, ror #24
  xar v10.2d, v10.2d, v1.2d, #49
  sri v13.2d, v12.2d, #21
  eor v8.16b, v1.16b, v8.16b
  shl v12.2d, v11.2d, #44
  eor x23, x10, x6, ror #39
  eor v1.16b, v1.16b, v6.16b
  eor x6, x17, x9, ror #57
  eor v17.16b, v31.16b, v3.16b
  shl v6.2d, v27.2d, #14
  sri v12.2d, v11.2d, #20
  bic x9, x21, x5, ror #47
  sri v6.2d, v27.2d, #50
  eor x1, x2, x1, ror #37
  xar v3.2d, v19.2d, v24.2d, #54
  xar v11.2d, v16.2d, v31.2d, #37
  eor x27, x2, x27
  xar v16.2d, v5.2d, v31.2d, #25
  eor x2, x2, x0, ror #35
  shl v31.2d, v25.2d, #55
  shl v5.2d, v8.2d, #62
  eor x3, x14, x3, ror #28
  sri v31.2d, v25.2d, #9
  bcax v27.16b, v9.16b, v28.16b, v18.16b
  eor x0, x10, x20, ror #62
  eor x10, x10, x19, ror #26
  eor x9, x13, x9, ror #24
  bic v25.16b, v29.16b, v21.16b
  eor x20, x14, x15, ror #20
  eor x19, x4, x12
  eor x30, x17, x30, ror #1
  bic x15, x26, x30, ror #55
  shl v19.2d, v17.2d, #8
  bic x17, x5, x13, ror #57
  bic v24.16b, v21.16b, v28.16b
  eor x12, x10, x15, ror #42
  eor x28, x14, x28, ror #44
  sri v26.2d, v14.2d, #23
  sri v19.2d, v17.2d, #56
  xar v14.2d, v20.2d, v4.2d, #8
  bic x15, x3, x22, ror #42
  bic x14, x30, x10, ror #31
  bic x13, x13, x25, ror #61
  eor x15, x26, x15, ror #39
  sri v5.2d, v8.2d, #2
  eor x13, x1, x13, ror #42
  bic x10, x10, x3, ror #17
  bic x26, x22, x26, ror #47
  eor v17.16b, v18.16b, v24.16b
  eor x3, x3, x14, ror #16
  shl v8.2d, v30.2d, #2
  shl v24.2d, v1.2d, #6
  eor x22, x22, x10, ror #5
  eor x14, x30, x26, ror #26
  ldr x30, [sp]
  bic x10, x8, x23, ror #42
  eor x26, x4, x30, ror #62
  bcax v4.16b, v29.16b, v18.16b, v9.16b
  eor v18.16b, v28.16b, v25.16b
  bic x30, x25, x1, ror #25
  sri v24.2d, v1.2d, #58
  eor x25, x25, x17, ror #10
  eor x17, x4, x11, ror #7
  sri v8.2d, v30.2d, #62
  bcax v28.16b, v13.16b, v6.16b, v15.16b
  str x25, [sp]
  bic x11, x23, x28
  bic v20.16b, v9.16b, v29.16b
  bic v25.16b, v13.16b, v12.16b
  bic v29.16b, v10.16b, v3.16b
  orn x4, x27, x28, ror #20
  bic v1.16b, v26.16b, v16.16b
  bic v9.16b, v3.16b, v0.16b
  eor x28, x28, x10, ror #22
  bic v30.16b, v12.16b, v22.16b
  bcax v13.16b, v12.16b, v15.16b, v13.16b
  eor v12.16b, v21.16b, v20.16b
  eor v29.16b, v0.16b, v29.16b
  bic x10, x1, x21, ror #2
  eor x1, x21, x30, ror #37
  eor v21.16b, v6.16b, v30.16b
  eor x30, x27, x11, ror #20
  bic x21, x27, x26, ror #50
  bic x11, x26, x8, ror #56
  bic v20.16b, v22.16b, v6.16b
  eor v9.16b, v11.16b, v9.16b
  bcax v6.16b, v5.16b, v16.16b, v31.16b
  eor v30.16b, v15.16b, v20.16b
  eor x23, x23, x11, ror #30
  bic x27, x2, x19, ror #9
  bic x11, x24, x7, ror #6
  eon x26, x4, x26, ror #50
  eor x4, x21, x8, ror #42
  bic v20.16b, v0.16b, v11.16b
  eor v0.16b, v22.16b, v25.16b
  bic v11.16b, v11.16b, v14.16b
  bic v22.16b, v23.16b, v24.16b
  bic x21, x29, x24, ror #41
  bic x8, x19, x29, ror #34
  eor x24, x24, x8, ror #53
  bic v15.16b, v14.16b, v10.16b
  eor x8, x7, x21, ror #17
  bcax v25.16b, v8.16b, v31.16b, v5.16b
  eor x21, x5, x10, ror #15
  ldr x10, [sp, #8]
  eor v31.16b, v31.16b, v1.16b
  eor v10.16b, v10.16b, v11.16b
  bic v1.16b, v2.16b, v19.16b
  eor x5, x2, x11, ror #20
  bcax v11.16b, v2.16b, v24.16b, v7.16b
  eor v20.16b, v14.16b, v20.16b
  bic x11, x17, x6, ror #46
  bic v14.16b, v7.16b, v2.16b
  bcax v2.16b, v24.16b, v19.16b, v23.16b
  eor v24.16b, v19.16b, v14.16b
  eor v19.16b, v17.16b, v21.16b
  eor x27, x29, x27, ror #21
  ldr x29, [x10, #48]
  bic v14.16b, v5.16b, v8.16b
  eor x25, x26, x25, ror #62
  eor v5.16b, v3.16b, v15.16b
  eor3 v3.16b, v13.16b, v12.16b, v31.16b
  eor v15.16b, v19.16b, v25.16b
  eor x30, x30, x29
  bic x29, x0, x20, ror #6
  eor v19.16b, v23.16b, v1.16b
  eor x29, x16, x29, ror #11
  bic x7, x7, x2, ror #38
  bic v8.16b, v8.16b, v26.16b
  eor x11, x0, x11, ror #63
  eor x2, x25, x12, ror #2
  bic x25, x16, x17, ror #10
  eor v14.16b, v26.16b, v14.16b
  eor x2, x2, x29, ror #46
  eor x19, x19, x7, ror #17
  eor3 v3.16b, v3.16b, v2.16b, v29.16b
  eor3 v26.16b, v10.16b, v27.16b, v24.16b
  bic x16, x20, x16, ror #47
  bic x0, x6, x0, ror #19
  eor v23.16b, v4.16b, v28.16b
  eor x7, x22, x23, ror #23
  eor x16, x17, x16, ror #7
  eor v1.16b, v23.16b, v5.16b
  eor v23.16b, v7.16b, v22.16b
  eor x6, x6, x25, ror #8
  eor x17, x5, x28, ror #56
  ldr q7, [x10, #32]
  eor x25, x13, x16, ror #33
  eor3 v22.16b, v26.16b, v14.16b, v30.16b
  eor x25, x25, x24, ror #25
  eor3 v26.16b, v15.16b, v20.16b, v11.16b
  eor v15.16b, v9.16b, v6.16b
  eor v8.16b, v16.16b, v8.16b
  eor v16.16b, v1.16b, v19.16b
  rax1 v1.2d, v3.2d, v22.2d
  eor x20, x20, x0, ror #39
  eor x0, x7, x1, ror #28
  eor x7, x4, x25, ror #23
  rax1 v3.2d, v26.2d, v3.2d
  eor x25, x17, x21, ror #44
  eor x17, x0, x8, ror #57
  eor v15.16b, v15.16b, v18.16b
  eor v15.16b, v15.16b, v23.16b
  eor x0, x17, x6, ror #41
  eor x17, x7, x3, ror #19
  eor v16.16b, v16.16b, v8.16b
  xar v8.2d, v8.2d, v1.2d, #3
  eor v7.16b, v0.16b, v7.16b
  xar v0.2d, v18.2d, v3.2d, #28
  eor x25, x25, x15, ror #16
  ldr x7, [x10, #56]
  add x10, x10, #64
  str x10, [sp, #8]
  eor v18.16b, v15.16b, v7.16b
  xar v15.2d, v6.2d, v3.2d, #46
  add v6.2d, v26.2d, v26.2d
  cbnz x7, Lfastpq_keccak_run3_sha3_first
  eor v19.16b, v1.16b, v19.16b
  eor x10, x30, x14, ror #35
  eor x2, x2, x27, ror #7
  sri v6.2d, v26.2d, #63
  eor x10, x10, x19, ror #37
  add v26.2d, v16.2d, v16.2d
  eor x10, x10, x9, ror #1
  sri v26.2d, v16.2d, #63
  eor x7, x2, x0, ror #62
  eor x25, x25, x11, ror #29
  rax1 v22.2d, v22.2d, v18.2d
  xar v17.2d, v17.2d, v22.2d, #44
  eor v6.16b, v16.16b, v6.16b
  eor x2, x2, x25, ror #27
  eor v25.16b, v22.16b, v25.16b
  xar v16.2d, v30.2d, v6.2d, #36
  eor v18.16b, v18.16b, v26.16b
  eor v30.16b, v18.16b, v31.16b
  eor v31.16b, v3.16b, v9.16b
  eor x9, x2, x9, ror #1
  eor x10, x10, x20, ror #63
  eor x25, x17, x25, ror #29
  eor x24, x7, x24, ror #49
  eor x23, x25, x23, ror #21
  eor x17, x17, x10, ror #63
  eor x20, x2, x20, ror #63
  eor x3, x7, x3, ror #20
  xar v13.2d, v13.2d, v18.2d, #63
  shl v26.2d, v19.2d, #43
  xar v9.2d, v23.2d, v3.2d, #61
  eor v23.16b, v3.16b, v7.16b
  xar v3.2d, v10.2d, v6.2d, #43
  eor x10, x10, x0, ror #60
  xar v7.2d, v29.2d, v18.2d, #19
  eor x21, x10, x21, ror #8
  eor x8, x25, x8, ror #55
  eor x12, x17, x12, ror #2
  eor v10.16b, v6.16b, v27.16b
  eor x0, x17, x29, ror #46
  xar v29.2d, v24.2d, v6.2d, #39
  shl v24.2d, v31.2d, #41
  eor v12.16b, v18.16b, v12.16b
  eor x29, x10, x11, ror #57
  eor x11, x7, x13, ror #24
  xar v5.2d, v5.2d, v1.2d, #49
  sri v26.2d, v19.2d, #21
  eor v19.16b, v1.16b, v28.16b
  shl v27.2d, v12.2d, #44
  eor x13, x25, x6, ror #39
  eor v28.16b, v1.16b, v4.16b
  eor x6, x7, x16, ror #57
  eor v1.16b, v22.16b, v20.16b
  shl v4.2d, v25.2d, #14
  sri v27.2d, v12.2d, #20
  bic x16, x0, x3, ror #47
  sri v4.2d, v25.2d, #50
  eor x19, x2, x19, ror #37
  xar v20.2d, v2.2d, v18.2d, #54
  xar v2.2d, v21.2d, v22.2d, #37
  eor x30, x2, x30
  xar v11.2d, v11.2d, v22.2d, #25
  eor x2, x2, x14, ror #35
  shl v25.2d, v10.2d, #55
  shl v12.2d, v19.2d, #62
  eor x5, x10, x5, ror #28
  sri v25.2d, v10.2d, #9
  bcax v21.16b, v7.16b, v16.16b, v8.16b
  eor x14, x25, x22, ror #62
  eor x22, x25, x1, ror #26
  eor x16, x23, x16, ror #24
  bic v22.16b, v9.16b, v17.16b
  eor x1, x10, x28, ror #20
  eor x25, x17, x26
  eor x7, x7, x4, ror #1
  bic x26, x12, x7, ror #55
  shl v18.2d, v1.2d, #8
  bic x4, x3, x23, ror #57
  bic v10.16b, v17.16b, v16.16b
  eor x26, x22, x26, ror #42
  eor x10, x10, x15, ror #44
  sri v24.2d, v31.2d, #23
  sri v18.2d, v1.2d, #56
  xar v31.2d, v14.2d, v6.2d, #8
  bic x28, x5, x20, ror #42
  bic x15, x7, x22, ror #31
  bic x23, x23, x21, ror #61
  eor x28, x12, x28, ror #39
  sri v12.2d, v19.2d, #2
  eor x23, x19, x23, ror #42
  bic x22, x22, x5, ror #17
  bic x12, x20, x12, ror #47
  eor v19.16b, v8.16b, v10.16b
  eor x5, x5, x15, ror #16
  shl v14.2d, v30.2d, #2
  shl v10.2d, v28.2d, #6
  eor x22, x20, x22, ror #5
  eor x20, x7, x12, ror #26
  ldr x7, [sp]
  bic x15, x24, x13, ror #42
  eor x12, x17, x7, ror #62
  bcax v6.16b, v9.16b, v8.16b, v7.16b
  eor v1.16b, v16.16b, v22.16b
  bic x7, x21, x19, ror #25
  sri v10.2d, v28.2d, #58
  eor x4, x21, x4, ror #10
  eor x17, x17, x27, ror #7
  sri v14.2d, v30.2d, #62
  bcax v8.16b, v26.16b, v4.16b, v3.16b
  bic x27, x13, x10
  bic v22.16b, v7.16b, v9.16b
  bic v30.16b, v26.16b, v27.16b
  bic v9.16b, v5.16b, v20.16b
  orn x21, x30, x10, ror #20
  bic v7.16b, v24.16b, v11.16b
  bic v16.16b, v20.16b, v0.16b
  eor x15, x10, x15, ror #22
  bic v28.16b, v27.16b, v23.16b
  bcax v26.16b, v27.16b, v3.16b, v26.16b
  eor v22.16b, v17.16b, v22.16b
  eor v9.16b, v0.16b, v9.16b
  bic x10, x19, x0, ror #2
  eor x19, x0, x7, ror #37
  eor v17.16b, v4.16b, v28.16b
  eor x27, x30, x27, ror #20
  bic x30, x30, x12, ror #50
  bic x7, x12, x24, ror #56
  bic v28.16b, v23.16b, v4.16b
  eor v27.16b, v2.16b, v16.16b
  bcax v4.16b, v12.16b, v11.16b, v25.16b
  eor v28.16b, v3.16b, v28.16b
  eor x0, x13, x7, ror #30
  bic x7, x2, x25, ror #9
  bic x13, x8, x29, ror #6
  eon x12, x21, x12, ror #50
  eor x30, x30, x24, ror #42
  bic v3.16b, v0.16b, v2.16b
  eor v0.16b, v23.16b, v30.16b
  bic v23.16b, v2.16b, v31.16b
  bic v2.16b, v29.16b, v10.16b
  bic x21, x11, x8, ror #41
  bic x24, x25, x11, ror #34
  eor x8, x8, x24, ror #53
  bic v16.16b, v31.16b, v5.16b
  eor x21, x29, x21, ror #17
  bcax v30.16b, v14.16b, v25.16b, v12.16b
  eor x24, x3, x10, ror #15
  ldr x10, [sp, #8]
  eor v7.16b, v25.16b, v7.16b
  eor v23.16b, v5.16b, v23.16b
  bic v25.16b, v15.16b, v18.16b
  eor x3, x2, x13, ror #20
  bcax v5.16b, v15.16b, v10.16b, v13.16b
  eor v3.16b, v31.16b, v3.16b
  bic x13, x17, x6, ror #46
  bic v15.16b, v13.16b, v15.16b
  bcax v31.16b, v10.16b, v18.16b, v29.16b
  eor v15.16b, v18.16b, v15.16b
  eor x11, x11, x7, ror #21
  ldr x7, [x10, #16]
  bic v18.16b, v12.16b, v14.16b
  eor v10.16b, v20.16b, v16.16b
  eor x27, x27, x7
  bic x7, x14, x1, ror #6
  eor v12.16b, v29.16b, v25.16b
  eor x7, x9, x7, ror #11
  bic x2, x29, x2, ror #38
  bic v16.16b, v14.16b, v24.16b
  eor x29, x14, x13, ror #63
  bic x13, x9, x17, ror #10
  eor v20.16b, v24.16b, v18.16b
  eor x2, x25, x2, ror #17
  bic x9, x1, x9, ror #47
  bic x25, x6, x14, ror #19
  eor x17, x17, x9, ror #7
  eor v29.16b, v13.16b, v2.16b
  eor x9, x6, x13, ror #8
  ldr q18, [x10]
  eor v2.16b, v11.16b, v16.16b
  eor x6, x1, x25, ror #39
  eor v0.16b, v0.16b, v18.16b
  ldp x25, x14, [sp, #16]
  ldp x13, x10, [sp, #48]
  zip2 v14.2d, v0.2d, v26.2d
  zip2 v18.2d, v8.2d, v28.2d
  zip2 v24.2d, v17.2d, v1.2d
  zip2 v11.2d, v22.2d, v6.2d
  zip2 v13.2d, v21.2d, v19.2d
  zip2 v16.2d, v29.2d, v31.2d
  add x1, x14, #1792
  add x10, x14, x10
  sub x13, x13, #1
  stp q14, q18, [x1]
  stp q24, q11, [x1, #32]
  zip2 v14.2d, v12.2d, v15.2d
  zip2 v18.2d, v5.2d, v27.2d
  stp q13, q16, [x1, #64]
  zip2 v24.2d, v9.2d, v10.2d
  zip2 v11.2d, v23.2d, v3.2d
  str x10, [sp, #24]
  zip2 v13.2d, v4.2d, v7.2d
  add x10, x14, #896
  str x13, [sp, #48]
  stp q14, q18, [x1, #96]
  stp d0, d26, [x10]
  stp d8, d28, [x10, #16]
  stp d17, d1, [x10, #32]
  stp d22, d6, [x10, #48]
  stp d21, d19, [x10, #64]
  stp d29, d31, [x10, #80]
  stp d12, d15, [x10, #96]
  stp d5, d27, [x10, #112]
  stp d9, d10, [x10, #128]
  stp d23, d3, [x10, #144]
  str d4, [x10, #160]
  stp q24, q11, [x1, #128]
  str d13, [x1, #160]
  cbz x13, Lfastpq_keccak_run3_sha3_last
  ror x1, x15, #20
  ror x10, x0, #20
  stp x27, x1, [x14]
  ror x1, x20, #35
  stp x10, x30, [x14, #16]
  ror x10, x28, #44
  stp x12, x1, [x14, #32]
  ror x1, x22, #61
  stp x10, x1, [x14, #48]
  ror x10, x5, #19
  ror x1, x26, #2
  stp x10, x1, [x14, #64]
  ror x10, x6, #63
  ror x1, x29, #57
  stp x10, x1, [x14, #80]
  ror x10, x9, #38
  ror x1, x17, #56
  stp x10, x1, [x14, #96]
  ror x10, x7, #46
  ror x1, x2, #37
  stp x10, x1, [x14, #112]
  ror x10, x3, #28
  ror x1, x21, #54
  stp x10, x1, [x14, #128]
  ror x10, x8, #48
  ror x1, x11, #7
  stp x10, x1, [x14, #144]
  ror x10, x16, #1
  str x10, [x14, #160]
  b Lfastpq_keccak_run3_sha3_block
Lfastpq_keccak_run3_sha3_last:
  ror x15, x15, #20
  ror x0, x0, #20
  ror x20, x20, #35
  stp q0, q26, [x25, #208]
  ror x28, x28, #44
  ror x22, x22, #61
  ror x5, x5, #19
  stp x27, x15, [x14]
  ror x26, x26, #2
  ror x6, x6, #63
  ror x29, x29, #57
  stp x0, x30, [x14, #16]
  ror x9, x9, #38
  ror x17, x17, #56
  ror x7, x7, #46
  stp x12, x20, [x14, #32]
  ror x2, x2, #37
  ror x3, x3, #28
  ror x21, x21, #54
  stp x28, x22, [x14, #48]
  ror x8, x8, #48
  ror x11, x11, #7
  ror x16, x16, #1
  stp x5, x26, [x14, #64]
  ror x24, x24, #8
  ror x19, x19, #25
  ror x23, x23, #23
  stp x6, x29, [x14, #80]
  ror x4, x4, #62
  stp x9, x17, [x14, #96]
  stp x7, x2, [x14, #112]
  stp x3, x21, [x14, #128]
  stp x8, x11, [x14, #144]
  str x16, [x14, #160]
  stp q8, q28, [x25, #240]
  stp q17, q1, [x25, #272]
  stp q22, q6, [x25, #304]
  stp q21, q19, [x25, #336]
  stp q29, q31, [x25, #368]
  stp q12, q15, [x25, #400]
  stp q5, q27, [x25, #432]
  stp q9, q10, [x25, #464]
  stp q23, q3, [x25, #496]
  stp q4, q7, [x25, #528]
  stp q2, q20, [x25, #560]
  str q30, [x25, #592]
  stp x27, x15, [x25]
  stp x0, x30, [x25, #16]
  stp x12, x20, [x25, #32]
  stp x28, x22, [x25, #48]
  stp x5, x26, [x25, #64]
  stp x6, x29, [x25, #80]
  stp x9, x17, [x25, #96]
  stp x7, x2, [x25, #112]
  stp x3, x21, [x25, #128]
  stp x8, x11, [x25, #144]
  stp x16, x24, [x25, #160]
  stp x19, x23, [x25, #176]
  str x4, [x25, #192]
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
FASTP_END fastpq_keccak_run3_sha3

FASTP_RODATA keccak_sha3
  .p2align 6, 0
Lkeccak_sha3_rounds01:
  .quad 0x0, 0x0, 0x1, 0x1, 0x8082, 0x1, 0x800000000000808a, 0x1
  .quad 0x8000000080008000, 0x1, 0x808b, 0x1, 0x80000001, 0x1, 0x8000000080008081, 0x1
  .quad 0x8000000000008009, 0x1, 0x8a, 0x1, 0x88, 0x1, 0x80008009, 0x1
  .quad 0x8000000a, 0x1, 0x8000808b, 0x1, 0x800000000000008b, 0x1, 0x8000000000008089, 0x1
  .quad 0x8000000000008003, 0x1, 0x8000000000008002, 0x1, 0x8000000000000080, 0x1, 0x800a, 0x1
  .quad 0x800000008000000a, 0x1, 0x8000000080008081, 0x1, 0x8000000000008080, 0x1, 0x80000001, 0x0
  .quad 0x8000000080008008, 0x0
  .p2align 6, 0
Lkeccak_sha3_rounds11:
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
