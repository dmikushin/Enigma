/* Source of wide_shifts.elf, an input of enigma_test_elf_ub: values of 16 and 32 bytes, for which the decompiler
   once shifted its 64-bit masks by 64 bits or more. Rebuild (gcc 16.2.1) with
     gcc -O2 -g -mavx2 -fcf-protection=none -fno-stack-protector -fno-asynchronous-unwind-tables \
         -ffile-prefix-map=$PWD=. -c wide_shifts.c -o wide_shifts.o
     ld -e 0 -z noseparate-code -T wide_shifts.ld wide_shifts.o -o wide_shifts.elf */
#include <immintrin.h>
#include <stdint.h>
#define AT(name) __attribute__((section(".text." name)))

struct pair { uint64_t first, second; };
struct block { int values[8]; };

/* One bit for each odd byte: single bits of a 32-byte register (op.cc, subflow.cc). */
AT("odd") unsigned odd_bytes(const void *bytes)
{
    return _mm256_movemask_epi8(_mm256_slli_epi16(_mm256_loadu_si256(bytes), 7));
}

/* The upper half of a 16-byte value against a constant (double.cc). */
AT("product") uint64_t small_product(uint64_t a, uint64_t b)
{
    unsigned __int128 product = (unsigned __int128)a * b;
    return product >= (unsigned __int128)5 << 64 ? 0 : (uint64_t)product;
}

/* A 16-byte constant split into the fields of a structure (subflow.cc). */
AT("pair") void clear_pair(struct pair *p) { *p = (struct pair){0, 0}; }

/* A register stored whole, with 32 bytes as the lane size (transform.hh). */
AT("block") void clear_block(struct block *b) { *b = (struct block){{0}}; }
