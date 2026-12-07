/* libFuzzer harness: the posix/libc-compatible mimalloc API on the default heap.
   The input is a sequence of operations over a slot table: mi_posix_memalign, mi_memalign,
   mi_aligned_alloc, mi_valloc, mi_pvalloc, mi_reallocarray, mi_reallocarr, mi_strdup/strndup,
   mi_wcsdup, mi_mbsdup, mi_usable_size/mi_good_size, and frees through mi_free,
   mi_free_sized, mi_free_aligned and mi_free_size_aligned with the block's real size/alignment.
   Every block is filled with a per-slot byte and checked before it is freed or resized.
   State: the default heap persists across inputs (that is the API under test); every block
   an input allocates is freed at its end and mi_collect(true) returns the pages. */
#include <errno.h>
#include <unistd.h>
#include <wchar.h>
#include <mimalloc.h>
#include "common.h"

#define SLOTS 128
#define MAX_SIZE_LOG 20

typedef struct slot_s { uint8_t* p; size_t size; size_t align; uint8_t fill; } slot_t;

static void slot_free(slot_t* s, uint8_t how) {
  if (s->p == NULL) return;
  CHECK(fz_is_filled(s->p, s->size, s->fill));
  switch (how % 4) {
    case 0: mi_free(s->p); break;
    case 1: if (s->align) mi_free_size_aligned(s->p, s->size, s->align); else mi_free_sized(s->p, s->size); break;
    case 2: if (s->align) mi_free_aligned(s->p, s->align); else mi_free(s->p); break;
    default: mi_cfree(s->p); break;
  }
  s->p = NULL; s->size = 0; s->align = 0;
}

static void slot_set(slot_t* s, void* p, size_t size, size_t align, uint8_t fill) {
  s->p = (uint8_t*)p; s->size = size; s->align = align; s->fill = fill;
  if (p != NULL) {
    if (align) CHECK(((uintptr_t)p % align) == 0);
    CHECK(mi_usable_size(p) >= size);
    memset(p, fill, size);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t len) {
  slot_t slots[SLOTS];
  memset(slots, 0, sizeof(slots));
  fz_in_t in = { data, len };
  while (in.len > 0) {
    const uint8_t op = fz_u8(&in) % 16;
    slot_t* s = &slots[fz_u8(&in) % SLOTS];
    const uint8_t fill = fz_u8(&in);
    switch (op) {
      case 0: { // posix_memalign with arbitrary alignment: must reject non-powers of two / < sizeof(void*)
        size_t align = fz_size(&in, 16);
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        slot_free(s, 0);
        void* p = (void*)1;
        int rc = mi_posix_memalign(&p, align, size);
        bool valid = align != 0 && (align & (align - 1)) == 0 && align % sizeof(void*) == 0;
        if (!valid) { CHECK(rc == EINVAL); break; }
        if (rc == 0) slot_set(s, p, size, align, fill); else CHECK(rc == ENOMEM);
        break;
      }
      case 1: { // memalign / aligned_alloc
        size_t align = (size_t)1 << (fz_u8(&in) % 17);
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        slot_free(s, 0);
        void* p = (fz_u8(&in) & 1) ? mi_memalign(align, size) : mi_aligned_alloc(align, size);
        slot_set(s, p, size, p ? align : 0, fill);
        break;
      }
      case 2: { // valloc / pvalloc
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        slot_free(s, 0);
        bool pv = fz_u8(&in) & 1;
        void* p = pv ? mi_pvalloc(size) : mi_valloc(size);
        if (p != NULL) CHECK(((uintptr_t)p % (uintptr_t)sysconf(_SC_PAGESIZE)) == 0);
        slot_set(s, p, size, 0, fill);
        break;
      }
      case 3: { // reallocarray: count*size with overflow
        size_t count = fz_size(&in, 24);
        size_t esize = fz_size(&in, 24);
        uint8_t* old = s->p; size_t oldsize = s->size;
        if (old) CHECK(fz_is_filled(old, oldsize, s->fill));
        if (s->align) { slot_free(s, 1); old = NULL; oldsize = 0; }
        bool ovf = esize != 0 && count > SIZE_MAX / esize;
        size_t total = ovf ? 0 : count * esize;
        if (ovf || total > ((size_t)1 << MAX_SIZE_LOG)) {
          errno = 0;
          if (ovf) { void* q = mi_reallocarray(old, count, esize); CHECK(q == NULL); CHECK(errno == EOVERFLOW || errno == ENOMEM); }
          break;
        }
        void* q = mi_reallocarray(old, count, esize);
        if (q == NULL && total != 0) break;  // old block untouched on failure
        if (q != NULL) {
          size_t keep = oldsize < total ? oldsize : total;
          CHECK(fz_is_filled((uint8_t*)q, keep, s->fill));
        }
        slot_set(s, q, total, 0, fill);
        break;
      }
      case 4: { // reallocarr (NetBSD): returns errno, updates the pointer in place
        size_t count = fz_size(&in, 12);
        size_t esize = fz_size(&in, 10);
        if (s->align) slot_free(s, 1);
        void* p = s->p; size_t oldsize = s->size;
        int rc = mi_reallocarr(&p, count, esize);
        if (rc != 0) { CHECK(p == s->p); break; }
        size_t total = count * esize;
        size_t keep = oldsize < total ? oldsize : total;
        if (p) CHECK(fz_is_filled((uint8_t*)p, keep, s->fill));
        slot_set(s, p, total, 0, fill);
        break;
      }
      case 5: case 6: { // strdup / strndup of an input slice
        size_t limit = fz_u16(&in);
        size_t n = fz_u16(&in) % 2048; if (n > in.len) n = in.len;
        const char* src = (const char*)in.data;
        char* buf = (char*)malloc(n + 1); memcpy(buf, src, n); buf[n] = 0;
        in.data += n; in.len -= n;
        slot_free(s, fill);
        char* d = (op == 5) ? mi_strdup(buf) : mi_strndup(buf, limit);
        CHECK(d != NULL);
        size_t sl = strlen(buf);
        size_t expect = (op == 5 || limit > sl) ? sl : limit;
        CHECK(strlen(d) == expect && memcmp(d, buf, expect) == 0);
        free(buf);
        slot_set(s, d, expect + 1, 0, fill);
        break;
      }
      case 7: { // wcsdup
        size_t n = fz_u8(&in) % 256;
        wchar_t* w = (wchar_t*)malloc((n + 1) * sizeof(wchar_t));
        size_t m = 0;
        for (size_t i = 0; i < n && in.len >= 2; i++) { wchar_t c = (wchar_t)fz_u16(&in); if (c == 0) break; w[m++] = c; }
        w[m] = 0;
        slot_free(s, fill);
        wchar_t* d = mi_wcsdup(w);
        CHECK(d != NULL && wcslen(d) == m && wmemcmp(d, w, m) == 0);
        free(w);
        slot_set(s, d, (m + 1) * sizeof(wchar_t), 0, fill);
        break;
      }
      case 8: { // mbsdup
        size_t n = fz_u8(&in); if (n > in.len) n = in.len;
        unsigned char* buf = (unsigned char*)malloc(n + 1); memcpy(buf, in.data, n); buf[n] = 0;
        in.data += n; in.len -= n;
        slot_free(s, fill);
        unsigned char* d = mi_mbsdup(buf);
        CHECK(d != NULL && strcmp((char*)d, (char*)buf) == 0);
        size_t sl = strlen((char*)buf);
        free(buf);
        slot_set(s, d, sl + 1, 0, fill);
        break;
      }
      case 9: { // good_size / usable_size
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        CHECK(mi_good_size(size) >= size);
        if (s->p) CHECK(mi_usable_size(s->p) >= s->size);
        break;
      }
      case 10: { // malloc_usable_size on calloc + zero check
        size_t count = fz_size(&in, 10), esize = fz_size(&in, 10);
        slot_free(s, fill);
        uint8_t* p = (uint8_t*)mi_calloc(count, esize);
        if (p) CHECK(fz_is_filled(p, count * esize, 0));
        slot_set(s, p, count * esize, 0, fill);
        break;
      }
      case 11: { // realloc / expand
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        if (s->align) slot_free(s, 1);
        size_t oldsize = s->size;
        void* q = mi_expand(s->p, size);
        if (q == NULL) q = mi_realloc(s->p, size);
        if (q == NULL && size != 0) break;
        size_t keep = oldsize < size ? oldsize : size;
        if (q) CHECK(fz_is_filled((uint8_t*)q, keep, s->fill));
        slot_set(s, q, size, 0, fill);
        break;
      }
      case 12: mi_collect(fill & 1); break;
      default: slot_free(s, fill); break;
    }
  }
  for (size_t i = 0; i < SLOTS; i++) slot_free(&slots[i], (uint8_t)i);
  mi_collect(true);
  return 0;
}
