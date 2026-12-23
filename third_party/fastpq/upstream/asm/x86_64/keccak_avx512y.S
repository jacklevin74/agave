#include "fastp_asm.h"
/* Written by gen/main.py.
 * Keccak with AVX-512 in 256-bit registers. */

FASTP_TEXT fastpq_keccak_seed4_avx512y
/* (s, bits, seed, tail): restarts slots from 4 words of seed and tail[j]. Byte 0 of bits selects slots; bytes 1, 2
 * and 3 select those whose blocks end after 72, 136 and 168 bytes. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_seed4_avx512y
  kmovb %esi, %k1
  shrl $8, %esi
  vpbroadcastq (%rdx), %ymm0
  vmovdqa64 (%rdi), %ymm1
  kmovb %esi, %k2
  shrl $8, %esi
  vpbroadcastq 8(%rdx), %ymm2
  vmovdqa64 32(%rdi), %ymm3
  kmovb %esi, %k3
  shrl $8, %esi
  vpbroadcastq Lkeccak_avx512y_top(%rip), %ymm4{%k2}{z}
  vpbroadcastq 16(%rdx), %ymm5
  kmovb %esi, %k2
  vpbroadcastq Lkeccak_avx512y_top(%rip), %ymm6{%k3}{z}
  vmovdqa64 64(%rdi), %ymm7
  vpxor %xmm8, %xmm8, %xmm8
  vpbroadcastq Lkeccak_avx512y_top(%rip), %ymm9{%k2}{z}
  vpbroadcastq 24(%rdx), %ymm10
  vmovdqa64 96(%rdi), %ymm11
  vmovdqa64 (%rcx), %ymm12
  vmovdqa64 128(%rdi), %ymm13
  vmovdqa64 160(%rdi), %ymm14
  vmovdqa64 %ymm0, %ymm1{%k1}
  vmovdqa64 192(%rdi), %ymm0
  vmovdqa64 224(%rdi), %ymm15
  vmovdqa64 %ymm2, %ymm3{%k1}
  vmovdqa64 %ymm1, (%rdi)
  vmovdqa64 256(%rdi), %ymm1
  vmovdqa64 %ymm3, 32(%rdi)
  vmovdqa64 288(%rdi), %ymm2
  vmovdqa64 %ymm5, %ymm7{%k1}
  vmovdqa64 %ymm7, 64(%rdi)
  vmovdqa64 320(%rdi), %ymm3
  vmovdqa64 %ymm10, %ymm11{%k1}
  vmovdqa64 352(%rdi), %ymm5
  vmovdqa64 %ymm12, %ymm13{%k1}
  vmovdqa64 %ymm8, %ymm14{%k1}
  vmovdqa64 %ymm11, 96(%rdi)
  vmovdqa64 384(%rdi), %ymm7
  vmovdqa64 %ymm8, %ymm0{%k1}
  vmovdqa64 %ymm8, %ymm15{%k1}
  vmovdqa64 %ymm13, 128(%rdi)
  vmovdqa64 416(%rdi), %ymm10
  vmovdqa64 %ymm4, %ymm1{%k1}
  vmovdqa64 %ymm8, %ymm2{%k1}
  vmovdqa64 %ymm14, 160(%rdi)
  vmovdqa64 448(%rdi), %ymm4
  vmovdqa64 %ymm0, 192(%rdi)
  vmovdqa64 480(%rdi), %ymm0
  vmovdqa64 %ymm15, 224(%rdi)
  vmovdqa64 512(%rdi), %ymm11
  vmovdqa64 %ymm8, %ymm3{%k1}
  vmovdqa64 %ymm1, 256(%rdi)
  vmovdqa64 544(%rdi), %ymm1
  vmovdqa64 %ymm2, 288(%rdi)
  vmovdqa64 576(%rdi), %ymm2
  vmovdqa64 %ymm8, %ymm5{%k1}
  vmovdqa64 %ymm3, 320(%rdi)
  vmovdqa64 608(%rdi), %ymm3
  vmovdqa64 %ymm8, %ymm7{%k1}
  vmovdqa64 %ymm5, 352(%rdi)
  vmovdqa64 640(%rdi), %ymm5
  vmovdqa64 %ymm8, %ymm10{%k1}
  vmovdqa64 %ymm7, 384(%rdi)
  vmovdqa64 672(%rdi), %ymm7
  vmovdqa64 %ymm8, %ymm4{%k1}
  vmovdqa64 %ymm10, 416(%rdi)
  vmovdqa64 704(%rdi), %ymm10
  vmovdqa64 %ymm8, %ymm0{%k1}
  vmovdqa64 %ymm6, %ymm11{%k1}
  vmovdqa64 %ymm4, 448(%rdi)
  vmovdqa64 736(%rdi), %ymm4
  vmovdqa64 %ymm8, %ymm1{%k1}
  vmovdqa64 %ymm0, 480(%rdi)
  vmovdqa64 768(%rdi), %ymm0
  vmovdqa64 %ymm11, 512(%rdi)
  vmovdqa64 %ymm8, %ymm2{%k1}
  vmovdqa64 %ymm8, %ymm3{%k1}
  vmovdqa64 %ymm1, 544(%rdi)
  vmovdqa64 %ymm9, %ymm5{%k1}
  vmovdqa64 %ymm2, 576(%rdi)
  vmovdqa64 %ymm3, 608(%rdi)
  vmovdqa64 %ymm8, %ymm7{%k1}
  vmovdqa64 %ymm5, 640(%rdi)
  vmovdqa64 %ymm8, %ymm10{%k1}
  vmovdqa64 %ymm7, 672(%rdi)
  vmovdqa64 %ymm8, %ymm4{%k1}
  vmovdqa64 %ymm10, 704(%rdi)
  vmovdqa64 %ymm8, %ymm0{%k1}
  vmovdqa64 %ymm4, 736(%rdi)
  vmovdqa64 %ymm0, 768(%rdi)
  retq
FASTP_END fastpq_keccak_seed4_avx512y

FASTP_TEXT fastpq_keccak_seed8_avx512y
/* (s, bits, seed, tail): restarts slots from 8 words of seed and tail[j]. Byte 0 of bits selects slots; bytes 1, 2
 * and 3 select those whose blocks end after 72, 136 and 168 bytes. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_seed8_avx512y
  kmovb %esi, %k1
  shrl $8, %esi
  vpbroadcastq (%rdx), %ymm0
  vmovdqa64 (%rdi), %ymm1
  kmovb %esi, %k2
  shrl $8, %esi
  vpbroadcastq 8(%rdx), %ymm2
  vmovdqa64 32(%rdi), %ymm3
  kmovb %esi, %k3
  shrl $8, %esi
  vpbroadcastq Lkeccak_avx512y_top(%rip), %ymm4{%k2}{z}
  vpbroadcastq 16(%rdx), %ymm5
  kmovb %esi, %k2
  vpbroadcastq Lkeccak_avx512y_top(%rip), %ymm6{%k3}{z}
  vmovdqa64 64(%rdi), %ymm7
  vpxor %xmm8, %xmm8, %xmm8
  vpbroadcastq Lkeccak_avx512y_top(%rip), %ymm9{%k2}{z}
  vpbroadcastq 24(%rdx), %ymm10
  vmovdqa64 96(%rdi), %ymm11
  vpbroadcastq 32(%rdx), %ymm12
  vmovdqa64 128(%rdi), %ymm13
  vpbroadcastq 40(%rdx), %ymm14
  vmovdqa64 %ymm0, %ymm1{%k1}
  vmovdqa64 160(%rdi), %ymm0
  vpbroadcastq 48(%rdx), %ymm15
  vmovdqa64 %ymm2, %ymm3{%k1}
  vmovdqa64 %ymm1, (%rdi)
  vmovdqa64 192(%rdi), %ymm1
  vpbroadcastq 56(%rdx), %ymm2
  vmovdqa64 %ymm3, 32(%rdi)
  vmovdqa64 (%rcx), %ymm3
  vmovdqa64 224(%rdi), %ymm16
  vmovdqa64 %ymm5, %ymm7{%k1}
  vmovdqa64 256(%rdi), %ymm5
  vmovdqa64 %ymm7, 64(%rdi)
  vmovdqa64 288(%rdi), %ymm7
  vmovdqa64 %ymm10, %ymm11{%k1}
  vmovdqa64 %ymm12, %ymm13{%k1}
  vmovdqa64 %ymm11, 96(%rdi)
  vmovdqa64 320(%rdi), %ymm10
  vmovdqa64 %ymm14, %ymm0{%k1}
  vmovdqa64 %ymm13, 128(%rdi)
  vmovdqa64 352(%rdi), %ymm11
  vmovdqa64 384(%rdi), %ymm12
  vmovdqa64 %ymm15, %ymm1{%k1}
  vmovdqa64 %ymm0, 160(%rdi)
  vmovdqa64 416(%rdi), %ymm0
  vpxorq %ymm3, %ymm4, %ymm4
  vmovdqa64 %ymm2, %ymm16{%k1}
  vmovdqa64 %ymm1, 192(%rdi)
  vmovdqa64 448(%rdi), %ymm1
  vmovdqa64 %ymm4, %ymm5{%k1}
  vmovdqa64 %ymm8, %ymm7{%k1}
  vmovdqa64 %ymm16, 224(%rdi)
  vmovdqa64 480(%rdi), %ymm2
  vmovdqa64 512(%rdi), %ymm3
  vmovdqa64 %ymm5, 256(%rdi)
  vmovdqa64 544(%rdi), %ymm4
  vmovdqa64 %ymm7, 288(%rdi)
  vmovdqa64 576(%rdi), %ymm5
  vmovdqa64 %ymm8, %ymm10{%k1}
  vmovdqa64 %ymm8, %ymm11{%k1}
  vmovdqa64 %ymm8, %ymm12{%k1}
  vmovdqa64 %ymm10, 320(%rdi)
  vmovdqa64 608(%rdi), %ymm7
  vmovdqa64 %ymm8, %ymm0{%k1}
  vmovdqa64 %ymm11, 352(%rdi)
  vmovdqa64 640(%rdi), %ymm10
  vmovdqa64 %ymm12, 384(%rdi)
  vmovdqa64 672(%rdi), %ymm11
  vmovdqa64 %ymm8, %ymm1{%k1}
  vmovdqa64 %ymm0, 416(%rdi)
  vmovdqa64 704(%rdi), %ymm0
  vmovdqa64 %ymm8, %ymm2{%k1}
  vmovdqa64 %ymm1, 448(%rdi)
  vmovdqa64 736(%rdi), %ymm1
  vmovdqa64 %ymm6, %ymm3{%k1}
  vmovdqa64 %ymm8, %ymm4{%k1}
  vmovdqa64 %ymm2, 480(%rdi)
  vmovdqa64 768(%rdi), %ymm2
  vmovdqa64 %ymm8, %ymm5{%k1}
  vmovdqa64 %ymm3, 512(%rdi)
  vmovdqa64 %ymm4, 544(%rdi)
  vmovdqa64 %ymm8, %ymm7{%k1}
  vmovdqa64 %ymm5, 576(%rdi)
  vmovdqa64 %ymm9, %ymm10{%k1}
  vmovdqa64 %ymm7, 608(%rdi)
  vmovdqa64 %ymm8, %ymm11{%k1}
  vmovdqa64 %ymm8, %ymm0{%k1}
  vmovdqa64 %ymm10, 640(%rdi)
  vmovdqa64 %ymm8, %ymm1{%k1}
  vmovdqa64 %ymm11, 672(%rdi)
  vmovdqa64 %ymm0, 704(%rdi)
  vmovdqa64 %ymm8, %ymm2{%k1}
  vmovdqa64 %ymm1, 736(%rdi)
  vmovdqa64 %ymm2, 768(%rdi)
  retq
FASTP_END fastpq_keccak_seed8_avx512y

FASTP_TEXT keccak_permute4_avx512y
/* Permutes the 4 states in vector registers 0 to 24. */
  .p2align 6
FASTP_STATIC keccak_permute4_avx512y
  leaq Lkeccak_avx512y_rc+192(%rip), %rax
  movq $-192, %r10
  .p2align 5
Lkeccak_permute4_avx512y_round:
  vmovdqa64 %ymm2, %ymm26
  vpternlogq $150, %ymm12, %ymm7, %ymm26
  vmovdqa64 %ymm0, %ymm25
  vpternlogq $150, %ymm10, %ymm5, %ymm25
  vmovdqa64 %ymm1, %ymm28
  vpternlogq $150, %ymm20, %ymm15, %ymm25
  vmovdqa64 %ymm3, %ymm29
  vpternlogq $150, %ymm22, %ymm17, %ymm26
  vpternlogq $150, %ymm13, %ymm8, %ymm29
  vpternlogq $150, %ymm23, %ymm18, %ymm29
  vpternlogq $150, %ymm11, %ymm6, %ymm28
  vprolq $1, %ymm26, %ymm30
  vpternlogq $150, %ymm30, %ymm25, %ymm11
  vpternlogq $150, %ymm30, %ymm25, %ymm1
  vmovdqa64 %ymm4, %ymm27
  vpternlogq $150, %ymm14, %ymm9, %ymm27
  vpternlogq $150, %ymm21, %ymm16, %ymm28
  vpternlogq $150, %ymm24, %ymm19, %ymm27
  vpternlogq $150, %ymm30, %ymm25, %ymm6
  vpternlogq $150, %ymm30, %ymm25, %ymm21
  vpternlogq $150, %ymm30, %ymm25, %ymm16
  vprolq $1, %ymm25, %ymm25
  vprolq $1, %ymm27, %ymm30
  vpternlogq $150, %ymm30, %ymm26, %ymm13
  vpternlogq $150, %ymm30, %ymm26, %ymm3
  vpternlogq $150, %ymm30, %ymm26, %ymm23
  vpternlogq $150, %ymm30, %ymm26, %ymm18
  vpternlogq $150, %ymm30, %ymm26, %ymm8
  vprolq $1, %ymm29, %ymm30
  vpternlogq $150, %ymm30, %ymm28, %ymm7
  vpternlogq $150, %ymm25, %ymm29, %ymm19
  vpternlogq $150, %ymm30, %ymm28, %ymm22
  vprolq $1, %ymm28, %ymm26
  vpternlogq $150, %ymm26, %ymm27, %ymm5
  vprolq $36, %ymm5, %ymm5
  vpternlogq $150, %ymm30, %ymm28, %ymm17
  vpternlogq $150, %ymm26, %ymm27, %ymm20
  vpternlogq $150, %ymm25, %ymm29, %ymm24
  vprolq $18, %ymm20, %ymm20
  vpternlogq $150, %ymm30, %ymm28, %ymm12
  vpternlogq $150, %ymm30, %ymm28, %ymm2
  vprolq $44, %ymm6, %ymm30
  vprolq $21, %ymm18, %ymm6
  vprolq $14, %ymm24, %ymm18
  vpternlogq $150, %ymm25, %ymm29, %ymm9
  vprolq $43, %ymm12, %ymm24
  vprolq $45, %ymm16, %ymm28
  vprolq $28, %ymm3, %ymm16
  vprolq $20, %ymm9, %ymm3
  vmovdqa64 %ymm30, %ymm12
  vpternlogq $210, %ymm6, %ymm24, %ymm12
  vmovdqa64 %ymm24, %ymm9
  vpternlogq $210, %ymm18, %ymm6, %ymm24
  vpternlogq $150, %ymm26, %ymm27, %ymm0
  vpternlogq $210, %ymm0, %ymm18, %ymm6
  vpternlogq $210, %ymm30, %ymm0, %ymm18
  vpternlogq $210, %ymm9, %ymm30, %ymm0
  vpternlogq $150, %ymm25, %ymm29, %ymm4
  vpternlogq $150, %ymm26, %ymm27, %ymm15
  vprolq $61, %ymm22, %ymm9
  vpternlogq $150, %ymm26, %ymm27, %ymm10
  vmovdqa64 %ymm9, %ymm27
  vprolq $1, %ymm1, %ymm26
  vprolq $25, %ymm13, %ymm1
  vpshufb Lkeccak_avx512y_bytes1(%rip), %ymm19, %ymm13
  vprolq $6, %ymm7, %ymm19
  vmovdqa64 %ymm26, %ymm7
  vprolq $3, %ymm10, %ymm10
  vmovdqa64 %ymm28, %ymm22
  vpternlogq $210, %ymm16, %ymm9, %ymm22
  vpternlogq $210, %ymm3, %ymm16, %ymm9
  vpternlogq $210, %ymm10, %ymm3, %ymm16
  vpternlogq $150, %ymm25, %ymm29, %ymm14
  vprolq $2, %ymm21, %ymm29
  vprolq $10, %ymm11, %ymm25
  vpshufb Lkeccak_avx512y_bytes7(%rip), %ymm23, %ymm11
  vprolq $27, %ymm4, %ymm23
  vpternlogq $210, %ymm1, %ymm19, %ymm7
  vmovdqa64 %ymm19, %ymm30
  vpternlogq $210, %ymm13, %ymm1, %ymm19
  vprolq $15, %ymm17, %ymm4
  vpxorq (%rax,%r10,1){1to4}, %ymm0, %ymm0
  vpternlogq $210, %ymm28, %ymm10, %ymm3
  vpternlogq $210, %ymm20, %ymm13, %ymm1
  vpternlogq $210, %ymm26, %ymm20, %ymm13
  vpternlogq $210, %ymm27, %ymm28, %ymm10
  vmovdqa64 %ymm12, %ymm28
  vprolq $55, %ymm8, %ymm21
  vprolq $39, %ymm14, %ymm8
  vpternlogq $150, %ymm19, %ymm3, %ymm28
  vmovdqa64 %ymm25, %ymm17
  vpternlogq $210, %ymm11, %ymm4, %ymm17
  vmovdqa64 %ymm4, %ymm27
  vprolq $62, %ymm2, %ymm14
  vpternlogq $210, %ymm23, %ymm11, %ymm4
  vpternlogq $210, %ymm5, %ymm23, %ymm11
  vprolq $41, %ymm15, %ymm15
  vmovdqa64 %ymm29, %ymm2
  vpternlogq $210, %ymm30, %ymm26, %ymm20
  vpternlogq $210, %ymm21, %ymm14, %ymm2
  vpternlogq $210, %ymm25, %ymm5, %ymm23
  vpternlogq $210, %ymm27, %ymm25, %ymm5
  vmovdqa64 %ymm24, %ymm26
  vpternlogq $150, %ymm1, %ymm10, %ymm26
  vmovdqa64 %ymm14, %ymm30
  vpternlogq $210, %ymm8, %ymm21, %ymm14
  vmovdqa64 %ymm0, %ymm25
  vpternlogq $210, %ymm15, %ymm8, %ymm21
  vpternlogq $210, %ymm29, %ymm15, %ymm8
  vpternlogq $150, %ymm7, %ymm16, %ymm25
  vmovdqa64 %ymm18, %ymm27
  vpternlogq $150, %ymm20, %ymm9, %ymm27
  vpternlogq $150, %ymm21, %ymm5, %ymm28
  vpternlogq $210, %ymm30, %ymm29, %ymm15
  vmovdqa64 %ymm6, %ymm29
  vpternlogq $150, %ymm8, %ymm17, %ymm26
  vpternlogq $150, %ymm2, %ymm11, %ymm27
  vprolq $1, %ymm26, %ymm30
  vpternlogq $150, %ymm14, %ymm23, %ymm25
  vpternlogq $150, %ymm30, %ymm25, %ymm3
  vpternlogq $150, %ymm13, %ymm22, %ymm29
  vpternlogq $150, %ymm30, %ymm25, %ymm19
  vpternlogq $150, %ymm30, %ymm25, %ymm21
  vpternlogq $150, %ymm30, %ymm25, %ymm12
  vpternlogq $150, %ymm30, %ymm25, %ymm5
  vprolq $1, %ymm27, %ymm30
  vpternlogq $150, %ymm30, %ymm26, %ymm22
  vpternlogq $150, %ymm30, %ymm26, %ymm13
  vpternlogq $150, %ymm15, %ymm4, %ymm29
  vpternlogq $150, %ymm30, %ymm26, %ymm4
  vpternlogq $150, %ymm30, %ymm26, %ymm6
  vpternlogq $150, %ymm30, %ymm26, %ymm15
  vprolq $1, %ymm29, %ymm26
  vpternlogq $150, %ymm26, %ymm28, %ymm1
  vpternlogq $150, %ymm26, %ymm28, %ymm24
  vprolq $1, %ymm25, %ymm30
  vprolq $1, %ymm28, %ymm25
  vpternlogq $150, %ymm25, %ymm27, %ymm23
  vpternlogq $150, %ymm25, %ymm27, %ymm0
  vpternlogq $150, %ymm25, %ymm27, %ymm16
  vpternlogq $150, %ymm25, %ymm27, %ymm14
  vpternlogq $150, %ymm25, %ymm27, %ymm7
  vprolq $1, %ymm12, %ymm27
  vpternlogq $150, %ymm30, %ymm29, %ymm2
  vprolq $44, %ymm3, %ymm12
  vpternlogq $150, %ymm30, %ymm29, %ymm9
  vprolq $21, %ymm4, %ymm3
  vprolq $14, %ymm2, %ymm4
  vprolq $43, %ymm1, %ymm2
  vprolq $45, %ymm5, %ymm25
  vmovdqa64 %ymm12, %ymm1
  vpternlogq $210, %ymm3, %ymm2, %ymm1
  vpternlogq $150, %ymm26, %ymm28, %ymm8
  vpternlogq $150, %ymm30, %ymm29, %ymm20
  vmovdqa64 %ymm2, %ymm5
  vpternlogq $210, %ymm4, %ymm3, %ymm2
  vpternlogq $150, %ymm26, %ymm28, %ymm17
  vpternlogq $150, %ymm26, %ymm28, %ymm10
  vpternlogq $210, %ymm0, %ymm4, %ymm3
  vpternlogq $210, %ymm12, %ymm0, %ymm4
  vpternlogq $210, %ymm5, %ymm12, %ymm0
  vprolq $3, %ymm7, %ymm7
  vprolq $28, %ymm6, %ymm5
  vprolq $20, %ymm9, %ymm6
  vprolq $25, %ymm13, %ymm12
  vpternlogq $150, %ymm30, %ymm29, %ymm11
  vpshufb Lkeccak_avx512y_bytes1(%rip), %ymm11, %ymm13
  vprolq $61, %ymm8, %ymm9
  vpxorq 8(%rax,%r10,1){1to4}, %ymm0, %ymm0
  vmovdqa64 %ymm25, %ymm8
  vpternlogq $210, %ymm5, %ymm9, %ymm8
  vprolq $6, %ymm10, %ymm11
  vpternlogq $150, %ymm30, %ymm29, %ymm18
  vprolq $10, %ymm19, %ymm30
  vprolq $36, %ymm16, %ymm16
  vprolq $41, %ymm23, %ymm23
  vmovdqa64 %ymm9, %ymm26
  vmovdqa64 %ymm27, %ymm10
  vpternlogq $210, %ymm6, %ymm5, %ymm9
  vpshufb Lkeccak_avx512y_bytes7(%rip), %ymm15, %ymm19
  vprolq $27, %ymm18, %ymm15
  vpternlogq $210, %ymm7, %ymm6, %ymm5
  vpternlogq $210, %ymm25, %ymm7, %ymm6
  vmovdqa64 %ymm11, %ymm28
  vpternlogq $210, %ymm26, %ymm25, %ymm7
  vprolq $15, %ymm17, %ymm18
  vpternlogq $210, %ymm12, %ymm11, %ymm10
  vpternlogq $210, %ymm13, %ymm12, %ymm11
  vmovdqa64 %ymm30, %ymm17
  vpternlogq $210, %ymm19, %ymm18, %ymm17
  vprolq $2, %ymm21, %ymm29
  vprolq $55, %ymm22, %ymm21
  vprolq $18, %ymm14, %ymm14
  vpternlogq $210, %ymm14, %ymm13, %ymm12
  vpternlogq $210, %ymm27, %ymm14, %ymm13
  vprolq $39, %ymm20, %ymm22
  vprolq $62, %ymm24, %ymm20
  vmovdqa64 %ymm29, %ymm24
  vpternlogq $210, %ymm28, %ymm27, %ymm14
  vpternlogq $210, %ymm21, %ymm20, %ymm24
  vmovdqa64 %ymm18, %ymm25
  vmovdqa64 %ymm20, %ymm28
  vpternlogq $210, %ymm22, %ymm21, %ymm20
  vpternlogq $210, %ymm15, %ymm19, %ymm18
  vpternlogq $210, %ymm16, %ymm15, %ymm19
  vpternlogq $210, %ymm23, %ymm22, %ymm21
  vpternlogq $210, %ymm29, %ymm23, %ymm22
  vpternlogq $210, %ymm28, %ymm29, %ymm23
  vpternlogq $210, %ymm30, %ymm16, %ymm15
  vpternlogq $210, %ymm25, %ymm30, %ymm16
  addq $16, %r10
  jne Lkeccak_permute4_avx512y_round
  retq
FASTP_END keccak_permute4_avx512y

FASTP_TEXT fastpq_keccak_run4_avx512y
/* (s, out, in0, in1, count, step): count times adds 136 bytes to slot 0 and to slot 1, permutes slots 0 to 3,
 * writes 168 bytes of slot j to out + 896 j and advances out by step.
 * Bits 8 and 9 of count skip in0 and in1. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_run4_avx512y
  movl $2, %r10d
  vmovdqa64 672(%rdi), %ymm21
  vmovdqa64 448(%rdi), %ymm14
  vmovdqa64 512(%rdi), %ymm16
  vmovdqa64 (%rdi), %ymm0
  vmovdqa64 96(%rdi), %ymm3
  vmovdqa64 128(%rdi), %ymm4
  vmovdqa64 384(%rdi), %ymm12
  vmovdqa64 192(%rdi), %ymm6
  vmovdqa64 288(%rdi), %ymm9
  vmovdqa64 768(%rdi), %ymm24
  movl $1, %eax
  vmovdqa64 224(%rdi), %ymm7
  vmovdqa64 608(%rdi), %ymm19
  vmovdqa64 640(%rdi), %ymm20
  vmovdqa64 160(%rdi), %ymm5
  vmovdqa64 736(%rdi), %ymm23
  vmovdqa64 256(%rdi), %ymm8
  vmovdqa64 416(%rdi), %ymm13
  vmovdqa64 576(%rdi), %ymm18
  vmovdqa64 320(%rdi), %ymm10
  kmovw %eax, %k1
  vmovdqa64 64(%rdi), %ymm2
  vmovdqa64 544(%rdi), %ymm17
  kmovw %r10d, %k2
  vmovdqa64 32(%rdi), %ymm1
  vmovdqa64 352(%rdi), %ymm11
  vmovdqa64 480(%rdi), %ymm15
  vmovdqa64 704(%rdi), %ymm22
Lfastpq_keccak_run4_avx512y_block:
  testl $256, %r8d
  jne Lfastpq_keccak_run4_avx512y_no0
  vpxorq 88(%rdx){1to4}, %ymm11, %ymm11{%k1}
  vpxorq 8(%rdx){1to4}, %ymm1, %ymm1{%k1}
  vpxorq (%rdx){1to4}, %ymm0, %ymm0{%k1}
  vpxorq 40(%rdx){1to4}, %ymm5, %ymm5{%k1}
  vpxorq 32(%rdx){1to4}, %ymm4, %ymm4{%k1}
  vpxorq 80(%rdx){1to4}, %ymm10, %ymm10{%k1}
  vpxorq 48(%rdx){1to4}, %ymm6, %ymm6{%k1}
  vpxorq 72(%rdx){1to4}, %ymm9, %ymm9{%k1}
  vpxorq 120(%rdx){1to4}, %ymm15, %ymm15{%k1}
  vpxorq 128(%rdx){1to4}, %ymm16, %ymm16{%k1}
  vpxorq 96(%rdx){1to4}, %ymm12, %ymm12{%k1}
  vpxorq 24(%rdx){1to4}, %ymm3, %ymm3{%k1}
  vpxorq 16(%rdx){1to4}, %ymm2, %ymm2{%k1}
  vpxorq 112(%rdx){1to4}, %ymm14, %ymm14{%k1}
  vpxorq 64(%rdx){1to4}, %ymm8, %ymm8{%k1}
  vpxorq 104(%rdx){1to4}, %ymm13, %ymm13{%k1}
  vpxorq 56(%rdx){1to4}, %ymm7, %ymm7{%k1}
  addq $136, %rdx
Lfastpq_keccak_run4_avx512y_no0:
  testl $512, %r8d
  jne Lfastpq_keccak_run4_avx512y_no1
  vpxorq 96(%rcx){1to4}, %ymm12, %ymm12{%k2}
  vpxorq 128(%rcx){1to4}, %ymm16, %ymm16{%k2}
  vpxorq 88(%rcx){1to4}, %ymm11, %ymm11{%k2}
  vpxorq (%rcx){1to4}, %ymm0, %ymm0{%k2}
  vpxorq 72(%rcx){1to4}, %ymm9, %ymm9{%k2}
  vpxorq 8(%rcx){1to4}, %ymm1, %ymm1{%k2}
  vpxorq 64(%rcx){1to4}, %ymm8, %ymm8{%k2}
  vpxorq 32(%rcx){1to4}, %ymm4, %ymm4{%k2}
  vpxorq 48(%rcx){1to4}, %ymm6, %ymm6{%k2}
  vpxorq 56(%rcx){1to4}, %ymm7, %ymm7{%k2}
  vpxorq 40(%rcx){1to4}, %ymm5, %ymm5{%k2}
  vpxorq 80(%rcx){1to4}, %ymm10, %ymm10{%k2}
  vpxorq 104(%rcx){1to4}, %ymm13, %ymm13{%k2}
  vpxorq 112(%rcx){1to4}, %ymm14, %ymm14{%k2}
  vpxorq 16(%rcx){1to4}, %ymm2, %ymm2{%k2}
  vpxorq 120(%rcx){1to4}, %ymm15, %ymm15{%k2}
  vpxorq 24(%rcx){1to4}, %ymm3, %ymm3{%k2}
  addq $136, %rcx
Lfastpq_keccak_run4_avx512y_no1:
  callq keccak_permute4_avx512y
  vpunpckhqdq %ymm11, %ymm10, %ymm31
  vmovdqu64 %xmm31, 976(%rsi)
  vpunpcklqdq %ymm3, %ymm2, %ymm27
  vmovdqu64 %xmm27, 16(%rsi)
  vextracti64x2 $1, %ymm27, 1808(%rsi)
  vpunpckhqdq %ymm13, %ymm12, %ymm26
  vpunpcklqdq %ymm17, %ymm16, %ymm29
  vextracti64x2 $1, %ymm29, 1920(%rsi)
  vpunpcklqdq %ymm13, %ymm12, %ymm28
  vextracti64x2 $1, %ymm28, 1888(%rsi)
  vextracti64x2 $1, %ymm26, 2784(%rsi)
  vmovdqu64 %xmm26, 992(%rsi)
  vpunpckhqdq %ymm7, %ymm6, %ymm27
  vextracti64x2 $1, %ymm27, 2736(%rsi)
  vextracti64x2 $1, %ymm31, 2768(%rsi)
  vpunpckhqdq %ymm3, %ymm2, %ymm30
  vpunpcklqdq %ymm1, %ymm0, %ymm31
  vpunpckhqdq %ymm5, %ymm4, %ymm25
  vmovdqu64 %xmm27, 944(%rsi)
  vpunpcklqdq %ymm19, %ymm18, %ymm27
  vpunpckhqdq %ymm9, %ymm8, %ymm26
  vextracti64x2 $1, %ymm25, 2720(%rsi)
  vmovdqu64 %xmm25, 928(%rsi)
  vpunpckhqdq %ymm15, %ymm14, %ymm25
  vmovdqu64 %xmm29, 128(%rsi)
  vmovdqu64 %xmm28, 96(%rsi)
  vmovdqu64 %xmm26, 960(%rsi)
  vextracti64x2 $1, %ymm31, 1792(%rsi)
  vmovdqu64 %xmm27, 144(%rsi)
  vmovdqu64 %xmm30, 912(%rsi)
  vextracti64x2 $1, %ymm30, 2704(%rsi)
  vextracti64x2 $1, %ymm25, 2800(%rsi)
  vpunpcklqdq %ymm15, %ymm14, %ymm30
  vextracti64x2 $1, %ymm27, 1936(%rsi)
  vmovdqu64 %xmm30, 112(%rsi)
  vextracti64x2 $1, %ymm30, 1904(%rsi)
  vpunpckhqdq %ymm1, %ymm0, %ymm28
  vmovdqu64 %xmm31, (%rsi)
  vmovdqu64 %xmm25, 1008(%rsi)
  vmovdqu64 %xmm28, 896(%rsi)
  vpunpcklqdq %ymm9, %ymm8, %ymm27
  vpunpcklqdq %ymm20, %ymm19, %ymm29
  vmovdqu64 %xmm29, 152(%rsi)
  vpunpckhqdq %ymm19, %ymm18, %ymm30
  vextracti64x2 $1, %ymm29, 1944(%rsi)
  vextracti64x2 $1, %ymm26, 2752(%rsi)
  vextracti64x2 $1, %ymm30, 2832(%rsi)
  vmovdqu64 %xmm30, 1040(%rsi)
  vpunpcklqdq %ymm5, %ymm4, %ymm29
  vmovdqu64 %xmm27, 64(%rsi)
  vpunpckhqdq %ymm17, %ymm16, %ymm30
  vextracti64x2 $1, %ymm27, 1856(%rsi)
  vextracti64x2 $1, %ymm30, 2816(%rsi)
  vextracti64x2 $1, %ymm28, 2688(%rsi)
  vpunpcklqdq %ymm7, %ymm6, %ymm25
  vpunpckhqdq %ymm20, %ymm19, %ymm31
  vextracti64x2 $1, %ymm25, 1840(%rsi)
  vextracti64x2 $1, %ymm29, 1824(%rsi)
  vpunpcklqdq %ymm11, %ymm10, %ymm27
  vextracti64x2 $1, %ymm27, 1872(%rsi)
  vextracti64x2 $1, %ymm31, 2840(%rsi)
  vmovdqu64 %xmm29, 32(%rsi)
  vmovdqu64 %xmm30, 1024(%rsi)
  vmovdqu64 %xmm25, 48(%rsi)
  vmovdqu64 %xmm27, 80(%rsi)
  vmovdqu64 %xmm31, 1048(%rsi)
  addq %r9, %rsi
  decb %r8b
  jne Lfastpq_keccak_run4_avx512y_block
  vmovdqa64 %ymm12, 384(%rdi)
  vmovdqa64 %ymm17, 544(%rdi)
  vmovdqa64 %ymm14, 448(%rdi)
  vmovdqa64 %ymm24, 768(%rdi)
  vmovdqa64 %ymm10, 320(%rdi)
  vmovdqa64 %ymm5, 160(%rdi)
  vmovdqa64 %ymm9, 288(%rdi)
  vmovdqa64 %ymm21, 672(%rdi)
  vmovdqa64 %ymm13, 416(%rdi)
  vmovdqa64 %ymm19, 608(%rdi)
  vmovdqa64 %ymm0, (%rdi)
  vmovdqa64 %ymm4, 128(%rdi)
  vmovdqa64 %ymm2, 64(%rdi)
  vmovdqa64 %ymm6, 192(%rdi)
  vmovdqa64 %ymm20, 640(%rdi)
  vmovdqa64 %ymm16, 512(%rdi)
  vmovdqa64 %ymm22, 704(%rdi)
  vmovdqa64 %ymm3, 96(%rdi)
  vmovdqa64 %ymm1, 32(%rdi)
  vmovdqa64 %ymm11, 352(%rdi)
  vmovdqa64 %ymm8, 256(%rdi)
  vmovdqa64 %ymm18, 576(%rdi)
  vmovdqa64 %ymm15, 480(%rdi)
  vmovdqa64 %ymm7, 224(%rdi)
  vmovdqa64 %ymm23, 736(%rdi)
  retq
FASTP_END fastpq_keccak_run4_avx512y

FASTP_TEXT fastpq_keccak_run1_avx512y
/* (s, out, in0, in1, count, step): count times adds 136 bytes to slot 0, permutes it,
 * writes 168 bytes of slot j to out + 896 j and advances out by step. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_run1_avx512y
  vmovq 448(%rdi), %xmm14
  vmovq 512(%rdi), %xmm16
  vmovq 32(%rdi), %xmm1
  vmovq 192(%rdi), %xmm6
  vmovq 160(%rdi), %xmm5
  vmovq 128(%rdi), %xmm4
  vmovq 704(%rdi), %xmm22
  vmovq 288(%rdi), %xmm9
  vmovq 320(%rdi), %xmm10
  vmovq 672(%rdi), %xmm21
  vmovq (%rdi), %xmm0
  vmovq 64(%rdi), %xmm2
  vmovq 256(%rdi), %xmm8
  vmovq 352(%rdi), %xmm11
  vmovq 768(%rdi), %xmm24
  vmovq 640(%rdi), %xmm20
  vmovq 96(%rdi), %xmm3
  vmovq 544(%rdi), %xmm17
  vmovq 384(%rdi), %xmm12
  vmovq 416(%rdi), %xmm13
  vmovq 736(%rdi), %xmm23
  vmovq 576(%rdi), %xmm18
  vmovq 224(%rdi), %xmm7
  vmovq 608(%rdi), %xmm19
  vmovq 480(%rdi), %xmm15
Lfastpq_keccak_run1_avx512y_block:
  vpxorq 16(%rdx){1to2}, %xmm2, %xmm2
  vpxorq 72(%rdx){1to2}, %xmm9, %xmm9
  vpxorq 64(%rdx){1to2}, %xmm8, %xmm8
  vpxorq 24(%rdx){1to2}, %xmm3, %xmm3
  vpxorq 112(%rdx){1to2}, %xmm14, %xmm14
  vpxorq 128(%rdx){1to2}, %xmm16, %xmm16
  vpxorq 120(%rdx){1to2}, %xmm15, %xmm15
  vpxorq 56(%rdx){1to2}, %xmm7, %xmm7
  vpxorq 8(%rdx){1to2}, %xmm1, %xmm1
  vpxorq (%rdx){1to2}, %xmm0, %xmm0
  vpxorq 80(%rdx){1to2}, %xmm10, %xmm10
  vpxorq 40(%rdx){1to2}, %xmm5, %xmm5
  vpxorq 88(%rdx){1to2}, %xmm11, %xmm11
  vpxorq 104(%rdx){1to2}, %xmm13, %xmm13
  vpxorq 32(%rdx){1to2}, %xmm4, %xmm4
  vpxorq 96(%rdx){1to2}, %xmm12, %xmm12
  vpxorq 48(%rdx){1to2}, %xmm6, %xmm6
  addq $136, %rdx
  callq keccak_permute4_avx512y
  vpunpcklqdq %xmm5, %xmm4, %xmm27
  vpunpcklqdq %xmm1, %xmm0, %xmm31
  vpunpcklqdq %xmm7, %xmm6, %xmm30
  vpunpcklqdq %xmm9, %xmm8, %xmm28
  vpunpcklqdq %xmm13, %xmm12, %xmm29
  vmovdqu64 %xmm29, 96(%rsi)
  vpunpcklqdq %xmm20, %xmm19, %xmm29
  vpunpcklqdq %xmm11, %xmm10, %xmm25
  vmovdqu64 %xmm25, 80(%rsi)
  vmovdqu64 %xmm30, 48(%rsi)
  vpunpcklqdq %xmm19, %xmm18, %xmm26
  vmovdqu64 %xmm26, 144(%rsi)
  vpunpcklqdq %xmm3, %xmm2, %xmm30
  vmovdqu64 %xmm30, 16(%rsi)
  vmovdqu64 %xmm31, (%rsi)
  vpunpcklqdq %xmm15, %xmm14, %xmm25
  vmovdqu64 %xmm25, 112(%rsi)
  vpunpcklqdq %xmm17, %xmm16, %xmm26
  vmovdqu64 %xmm27, 32(%rsi)
  vmovdqu64 %xmm26, 128(%rsi)
  vmovdqu64 %xmm29, 152(%rsi)
  vmovdqu64 %xmm28, 64(%rsi)
  addq %r9, %rsi
  decq %r8
  jne Lfastpq_keccak_run1_avx512y_block
  vmovq %xmm10, 320(%rdi)
  vmovq %xmm0, (%rdi)
  vmovq %xmm18, 576(%rdi)
  vmovq %xmm2, 64(%rdi)
  vmovq %xmm5, 160(%rdi)
  vmovq %xmm6, 192(%rdi)
  vmovq %xmm20, 640(%rdi)
  vmovq %xmm4, 128(%rdi)
  vmovq %xmm11, 352(%rdi)
  vmovq %xmm7, 224(%rdi)
  vmovq %xmm24, 768(%rdi)
  vmovq %xmm22, 704(%rdi)
  vmovq %xmm17, 544(%rdi)
  vmovq %xmm9, 288(%rdi)
  vmovq %xmm13, 416(%rdi)
  vmovq %xmm16, 512(%rdi)
  vmovq %xmm3, 96(%rdi)
  vmovq %xmm1, 32(%rdi)
  vmovq %xmm19, 608(%rdi)
  vmovq %xmm12, 384(%rdi)
  vmovq %xmm8, 256(%rdi)
  vmovq %xmm15, 480(%rdi)
  vmovq %xmm23, 736(%rdi)
  vmovq %xmm21, 672(%rdi)
  vmovq %xmm14, 448(%rdi)
  retq
FASTP_END fastpq_keccak_run1_avx512y

FASTP_TEXT fastpq_keccak_chain1_avx512y
/* (s, out, in, count): count times adds 136 bytes to slot 0 and permutes it; then writes 64 bytes to out. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_chain1_avx512y
  vmovq 448(%rdi), %xmm14
  vmovq 512(%rdi), %xmm16
  vmovq 32(%rdi), %xmm1
  vmovq 192(%rdi), %xmm6
  vmovq 160(%rdi), %xmm5
  vmovq 128(%rdi), %xmm4
  vmovq 704(%rdi), %xmm22
  vmovq 288(%rdi), %xmm9
  vmovq 320(%rdi), %xmm10
  vmovq 672(%rdi), %xmm21
  vmovq (%rdi), %xmm0
  vmovq 64(%rdi), %xmm2
  vmovq 256(%rdi), %xmm8
  vmovq 352(%rdi), %xmm11
  vmovq 768(%rdi), %xmm24
  vmovq 640(%rdi), %xmm20
  vmovq 96(%rdi), %xmm3
  vmovq 544(%rdi), %xmm17
  vmovq 384(%rdi), %xmm12
  vmovq 416(%rdi), %xmm13
  vmovq 736(%rdi), %xmm23
  vmovq 576(%rdi), %xmm18
  vmovq 224(%rdi), %xmm7
  vmovq 608(%rdi), %xmm19
  vmovq 480(%rdi), %xmm15
Lfastpq_keccak_chain1_avx512y_block:
  vpxorq 16(%rdx){1to2}, %xmm2, %xmm2
  vpxorq 72(%rdx){1to2}, %xmm9, %xmm9
  vpxorq 64(%rdx){1to2}, %xmm8, %xmm8
  vpxorq 24(%rdx){1to2}, %xmm3, %xmm3
  vpxorq 112(%rdx){1to2}, %xmm14, %xmm14
  vpxorq 128(%rdx){1to2}, %xmm16, %xmm16
  vpxorq 120(%rdx){1to2}, %xmm15, %xmm15
  vpxorq 56(%rdx){1to2}, %xmm7, %xmm7
  vpxorq 8(%rdx){1to2}, %xmm1, %xmm1
  vpxorq (%rdx){1to2}, %xmm0, %xmm0
  vpxorq 80(%rdx){1to2}, %xmm10, %xmm10
  vpxorq 40(%rdx){1to2}, %xmm5, %xmm5
  vpxorq 88(%rdx){1to2}, %xmm11, %xmm11
  vpxorq 104(%rdx){1to2}, %xmm13, %xmm13
  vpxorq 32(%rdx){1to2}, %xmm4, %xmm4
  vpxorq 96(%rdx){1to2}, %xmm12, %xmm12
  vpxorq 48(%rdx){1to2}, %xmm6, %xmm6
  addq $136, %rdx
  callq keccak_permute4_avx512y
  decq %rcx
  jne Lfastpq_keccak_chain1_avx512y_block
  vpunpcklqdq %xmm1, %xmm0, %xmm25
  vmovq %xmm0, (%rdi)
  vmovq %xmm1, 32(%rdi)
  vpunpcklqdq %xmm3, %xmm2, %xmm0
  vmovdqu64 %xmm25, (%rsi)
  vmovq %xmm2, 64(%rdi)
  vpunpcklqdq %xmm5, %xmm4, %xmm1
  vmovdqu64 %xmm0, 16(%rsi)
  vmovq %xmm3, 96(%rdi)
  vpunpcklqdq %xmm7, %xmm6, %xmm0
  vmovdqu64 %xmm1, 32(%rsi)
  vmovq %xmm4, 128(%rdi)
  vmovdqu64 %xmm0, 48(%rsi)
  vmovq %xmm5, 160(%rdi)
  vmovq %xmm6, 192(%rdi)
  vmovq %xmm7, 224(%rdi)
  vmovq %xmm8, 256(%rdi)
  vmovq %xmm9, 288(%rdi)
  vmovq %xmm10, 320(%rdi)
  vmovq %xmm11, 352(%rdi)
  vmovq %xmm12, 384(%rdi)
  vmovq %xmm13, 416(%rdi)
  vmovq %xmm14, 448(%rdi)
  vmovq %xmm15, 480(%rdi)
  vmovq %xmm16, 512(%rdi)
  vmovq %xmm17, 544(%rdi)
  vmovq %xmm18, 576(%rdi)
  vmovq %xmm19, 608(%rdi)
  vmovq %xmm20, 640(%rdi)
  vmovq %xmm21, 672(%rdi)
  vmovq %xmm22, 704(%rdi)
  vmovq %xmm23, 736(%rdi)
  vmovq %xmm24, 768(%rdi)
  retq
FASTP_END fastpq_keccak_chain1_avx512y

FASTP_TEXT fastpq_keccak_one136_avx512y
/* (s, in, count): count times adds 136 bytes to the 25 words at s and permutes them. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_one136_avx512y
  vmovq (%rdi), %xmm0
  vmovq 8(%rdi), %xmm1
  vmovq 16(%rdi), %xmm2
  vmovq 24(%rdi), %xmm3
  vmovq 32(%rdi), %xmm4
  vmovq 40(%rdi), %xmm5
  vmovq 48(%rdi), %xmm6
  vmovq 56(%rdi), %xmm7
  vmovq 64(%rdi), %xmm8
  vmovq 72(%rdi), %xmm9
  vmovq 80(%rdi), %xmm10
  vmovq 88(%rdi), %xmm11
  vmovq 96(%rdi), %xmm12
  vmovq 104(%rdi), %xmm13
  vmovq 112(%rdi), %xmm14
  vmovq 120(%rdi), %xmm15
  vmovq 128(%rdi), %xmm16
  vmovq 136(%rdi), %xmm17
  vmovq 144(%rdi), %xmm18
  vmovq 152(%rdi), %xmm19
  vmovq 160(%rdi), %xmm20
  vmovq 168(%rdi), %xmm21
  vmovq 176(%rdi), %xmm22
  vmovq 184(%rdi), %xmm23
  vmovq 192(%rdi), %xmm24
Lfastpq_keccak_one136_avx512y_block:
  vpxorq (%rsi){1to2}, %xmm0, %xmm0
  vpxorq 8(%rsi){1to2}, %xmm1, %xmm1
  vpxorq 16(%rsi){1to2}, %xmm2, %xmm2
  vpxorq 24(%rsi){1to2}, %xmm3, %xmm3
  vpxorq 32(%rsi){1to2}, %xmm4, %xmm4
  vpxorq 40(%rsi){1to2}, %xmm5, %xmm5
  vpxorq 48(%rsi){1to2}, %xmm6, %xmm6
  vpxorq 56(%rsi){1to2}, %xmm7, %xmm7
  vpxorq 64(%rsi){1to2}, %xmm8, %xmm8
  vpxorq 72(%rsi){1to2}, %xmm9, %xmm9
  vpxorq 80(%rsi){1to2}, %xmm10, %xmm10
  vpxorq 88(%rsi){1to2}, %xmm11, %xmm11
  vpxorq 96(%rsi){1to2}, %xmm12, %xmm12
  vpxorq 104(%rsi){1to2}, %xmm13, %xmm13
  vpxorq 112(%rsi){1to2}, %xmm14, %xmm14
  vpxorq 120(%rsi){1to2}, %xmm15, %xmm15
  vpxorq 128(%rsi){1to2}, %xmm16, %xmm16
  addq $136, %rsi
  callq keccak_permute4_avx512y
  decq %rdx
  jne Lfastpq_keccak_one136_avx512y_block
  vmovq %xmm0, (%rdi)
  vmovq %xmm1, 8(%rdi)
  vmovq %xmm2, 16(%rdi)
  vmovq %xmm3, 24(%rdi)
  vmovq %xmm4, 32(%rdi)
  vmovq %xmm5, 40(%rdi)
  vmovq %xmm6, 48(%rdi)
  vmovq %xmm7, 56(%rdi)
  vmovq %xmm8, 64(%rdi)
  vmovq %xmm9, 72(%rdi)
  vmovq %xmm10, 80(%rdi)
  vmovq %xmm11, 88(%rdi)
  vmovq %xmm12, 96(%rdi)
  vmovq %xmm13, 104(%rdi)
  vmovq %xmm14, 112(%rdi)
  vmovq %xmm15, 120(%rdi)
  vmovq %xmm16, 128(%rdi)
  vmovq %xmm17, 136(%rdi)
  vmovq %xmm18, 144(%rdi)
  vmovq %xmm19, 152(%rdi)
  vmovq %xmm20, 160(%rdi)
  vmovq %xmm21, 168(%rdi)
  vmovq %xmm22, 176(%rdi)
  vmovq %xmm23, 184(%rdi)
  vmovq %xmm24, 192(%rdi)
  retq
FASTP_END fastpq_keccak_one136_avx512y

FASTP_TEXT fastpq_keccak_one168_avx512y
/* (s, in, count): count times adds 168 bytes to the 25 words at s and permutes them. */
  .p2align 6
FASTP_LOCAL fastpq_keccak_one168_avx512y
  vmovq (%rdi), %xmm0
  vmovq 8(%rdi), %xmm1
  vmovq 16(%rdi), %xmm2
  vmovq 24(%rdi), %xmm3
  vmovq 32(%rdi), %xmm4
  vmovq 40(%rdi), %xmm5
  vmovq 48(%rdi), %xmm6
  vmovq 56(%rdi), %xmm7
  vmovq 64(%rdi), %xmm8
  vmovq 72(%rdi), %xmm9
  vmovq 80(%rdi), %xmm10
  vmovq 88(%rdi), %xmm11
  vmovq 96(%rdi), %xmm12
  vmovq 104(%rdi), %xmm13
  vmovq 112(%rdi), %xmm14
  vmovq 120(%rdi), %xmm15
  vmovq 128(%rdi), %xmm16
  vmovq 136(%rdi), %xmm17
  vmovq 144(%rdi), %xmm18
  vmovq 152(%rdi), %xmm19
  vmovq 160(%rdi), %xmm20
  vmovq 168(%rdi), %xmm21
  vmovq 176(%rdi), %xmm22
  vmovq 184(%rdi), %xmm23
  vmovq 192(%rdi), %xmm24
Lfastpq_keccak_one168_avx512y_block:
  vpxorq (%rsi){1to2}, %xmm0, %xmm0
  vpxorq 8(%rsi){1to2}, %xmm1, %xmm1
  vpxorq 16(%rsi){1to2}, %xmm2, %xmm2
  vpxorq 24(%rsi){1to2}, %xmm3, %xmm3
  vpxorq 32(%rsi){1to2}, %xmm4, %xmm4
  vpxorq 40(%rsi){1to2}, %xmm5, %xmm5
  vpxorq 48(%rsi){1to2}, %xmm6, %xmm6
  vpxorq 56(%rsi){1to2}, %xmm7, %xmm7
  vpxorq 64(%rsi){1to2}, %xmm8, %xmm8
  vpxorq 72(%rsi){1to2}, %xmm9, %xmm9
  vpxorq 80(%rsi){1to2}, %xmm10, %xmm10
  vpxorq 88(%rsi){1to2}, %xmm11, %xmm11
  vpxorq 96(%rsi){1to2}, %xmm12, %xmm12
  vpxorq 104(%rsi){1to2}, %xmm13, %xmm13
  vpxorq 112(%rsi){1to2}, %xmm14, %xmm14
  vpxorq 120(%rsi){1to2}, %xmm15, %xmm15
  vpxorq 128(%rsi){1to2}, %xmm16, %xmm16
  vpxorq 136(%rsi){1to2}, %xmm17, %xmm17
  vpxorq 144(%rsi){1to2}, %xmm18, %xmm18
  vpxorq 152(%rsi){1to2}, %xmm19, %xmm19
  vpxorq 160(%rsi){1to2}, %xmm20, %xmm20
  addq $168, %rsi
  callq keccak_permute4_avx512y
  decq %rdx
  jne Lfastpq_keccak_one168_avx512y_block
  vmovq %xmm0, (%rdi)
  vmovq %xmm1, 8(%rdi)
  vmovq %xmm2, 16(%rdi)
  vmovq %xmm3, 24(%rdi)
  vmovq %xmm4, 32(%rdi)
  vmovq %xmm5, 40(%rdi)
  vmovq %xmm6, 48(%rdi)
  vmovq %xmm7, 56(%rdi)
  vmovq %xmm8, 64(%rdi)
  vmovq %xmm9, 72(%rdi)
  vmovq %xmm10, 80(%rdi)
  vmovq %xmm11, 88(%rdi)
  vmovq %xmm12, 96(%rdi)
  vmovq %xmm13, 104(%rdi)
  vmovq %xmm14, 112(%rdi)
  vmovq %xmm15, 120(%rdi)
  vmovq %xmm16, 128(%rdi)
  vmovq %xmm17, 136(%rdi)
  vmovq %xmm18, 144(%rdi)
  vmovq %xmm19, 152(%rdi)
  vmovq %xmm20, 160(%rdi)
  vmovq %xmm21, 168(%rdi)
  vmovq %xmm22, 176(%rdi)
  vmovq %xmm23, 184(%rdi)
  vmovq %xmm24, 192(%rdi)
  retq
FASTP_END fastpq_keccak_one168_avx512y

FASTP_RODATA keccak_avx512y
  .p2align 6, 0
Lkeccak_avx512y_top:
  .quad 0x8000000000000000
  .p2align 6, 0
Lkeccak_avx512y_rc:
  .quad 0x1, 0x8082, 0x800000000000808a, 0x8000000080008000, 0x808b, 0x80000001, 0x8000000080008081, 0x8000000000008009
  .quad 0x8a, 0x88, 0x80008009, 0x8000000a, 0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003
  .quad 0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008
  .p2align 6, 0
Lkeccak_avx512y_bytes1:
  .byte 0x7, 0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0xf, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x7, 0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0xf, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x7, 0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0xf, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0x7, 0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0xf, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe
  .p2align 6, 0
Lkeccak_avx512y_bytes7:
  .byte 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x0, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x8, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x0, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x8, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x0, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x8, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x0, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x8
FASTP_TEXT
