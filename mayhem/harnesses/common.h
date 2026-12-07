// Shared helpers for the mayhem/ mimalloc harnesses: an input byte reader and fill checks.
#ifndef MAYHEM_MI_COMMON_H
#define MAYHEM_MI_COMMON_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); abort(); } } while(0)

typedef struct fz_in_s { const uint8_t* data; size_t len; } fz_in_t;

static inline uint8_t fz_u8(fz_in_t* in) {
  if (in->len == 0) return 0;
  in->len--; return *in->data++;
}
static inline uint16_t fz_u16(fz_in_t* in) { uint16_t v = fz_u8(in); return (uint16_t)((v << 8) | fz_u8(in)); }

// log-uniform size up to 2^maxlog - 1
static inline size_t fz_size(fz_in_t* in, unsigned maxlog) {
  const unsigned log = fz_u8(in) % (maxlog + 1);
  size_t v = fz_u8(in);
  v = (v << 8) | fz_u8(in);
  v = (v << 8) | fz_u8(in);
  return v & (((size_t)1 << log) - 1);
}

static inline bool fz_is_filled(const uint8_t* p, size_t size, uint8_t c) {
  static uint8_t pattern[4096];
  memset(pattern, c, sizeof(pattern));
  for (size_t i = 0; i < size; i += sizeof(pattern)) {
    const size_t n = (size - i < sizeof(pattern) ? size - i : sizeof(pattern));
    if (memcmp(p + i, pattern, n) != 0) return false;
  }
  return true;
}
#endif
