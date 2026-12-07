/* libFuzzer harness: cross-thread free and thread teardown.
   The input is split into phases. Each phase runs on a fresh pthread that is joined before the
   next phase starts (so execution is deterministic): it allocates into and frees from a shared
   slot table, optionally on a private mi_heap_new() heap it then deletes or destroys, and exits
   (mi_thread_done). Later phases and the main thread therefore free blocks whose owning thread
   has exited (the abandoned-page / multi-threaded free paths in free.c, page.c, arena-page.c).
   Block contents are checked against a per-slot fill byte before every free/realloc.
   State: the shared table is emptied at the end of each input and mi_collect(true) runs. */
#include <pthread.h>
#include <mimalloc.h>
#include "common.h"

#define SLOTS 128
#define MAX_SIZE_LOG 20

typedef struct slot_s { uint8_t* p; size_t size; uint8_t fill; bool private_heap; } slot_t;

static slot_t slots[SLOTS];

typedef struct phase_s { const uint8_t* data; size_t len; } phase_t;

static void slot_free(slot_t* s) {
  if (s->p == NULL) return;
  CHECK(fz_is_filled(s->p, s->size, s->fill));
  mi_free(s->p);
  s->p = NULL; s->size = 0; s->private_heap = false;
}

static void* run_phase(void* arg) {
  phase_t* ph = (phase_t*)arg;
  fz_in_t in = { ph->data, ph->len };
  const uint8_t mode = fz_u8(&in);
  mi_heap_t* heap = (mode & 1) ? mi_heap_new() : NULL;
  while (in.len > 0) {
    const uint8_t op = fz_u8(&in) % 8;
    slot_t* s = &slots[fz_u8(&in) % SLOTS];
    const uint8_t fill = fz_u8(&in);
    switch (op) {
      case 0: case 1: { // allocate (default heap or private heap)
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        slot_free(s);
        bool priv = heap != NULL && (op == 1);
        uint8_t* p = (uint8_t*)(priv ? mi_heap_malloc(heap, size) : mi_malloc(size));
        if (p == NULL) break;
        CHECK(mi_usable_size(p) >= size);
        memset(p, fill, size);
        s->p = p; s->size = size; s->fill = fill; s->private_heap = priv;
        break;
      }
      case 2: { // zalloc aligned
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        size_t align = (size_t)1 << (fz_u8(&in) % 16);
        slot_free(s);
        uint8_t* p = (uint8_t*)mi_zalloc_aligned(size, align);
        if (p == NULL) break;
        CHECK(((uintptr_t)p % align) == 0 && fz_is_filled(p, size, 0));
        memset(p, fill, size);
        s->p = p; s->size = size; s->fill = fill; s->private_heap = false;
        break;
      }
      case 3: { // realloc a block that may belong to another (possibly exited) thread
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        if (s->private_heap) break;  // keep private-heap blocks out of realloc: heap_destroy frees them
        if (s->p) CHECK(fz_is_filled(s->p, s->size, s->fill));
        uint8_t* q = (uint8_t*)mi_realloc(s->p, size);
        if (q == NULL && size != 0) break;
        size_t keep = s->size < size ? s->size : size;
        if (q) { CHECK(fz_is_filled(q, keep, s->fill)); memset(q, fill, size); }
        s->p = q; s->size = q ? size : 0; s->fill = fill; s->private_heap = false;
        break;
      }
      case 4: if (s->p) CHECK(mi_check_owned(s->p)); break;
      case 5: mi_collect(fill & 1); break;
      default: slot_free(s); break;
    }
  }
  if (heap != NULL) {
    if (mode & 2) {
      // destroy frees every block of the heap: drop them from the table first
      for (size_t i = 0; i < SLOTS; i++) {
        if (slots[i].p && slots[i].private_heap) { slots[i].p = NULL; slots[i].size = 0; slots[i].private_heap = false; }
      }
      mi_heap_destroy(heap);
    } else {
      mi_heap_delete(heap);  // live blocks migrate to the main heap
      for (size_t i = 0; i < SLOTS; i++) slots[i].private_heap = false;
    }
  }
  if (mode & 4) mi_collect(true);
  mi_thread_done();
  return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t len) {
  memset(slots, 0, sizeof(slots));
  // phases are separated by the 2-byte marker 0xFF 0x00
  size_t start = 0;
  int nphases = 0;
  for (size_t i = 0; i <= len && nphases < 16; i++) {
    if (i == len || (i + 1 < len && data[i] == 0xFF && data[i + 1] == 0x00)) {
      phase_t ph = { data + start, i - start };
      pthread_t t;
      if (pthread_create(&t, NULL, run_phase, &ph) != 0) abort();
      pthread_join(t, NULL);
      nphases++;
      start = i + 2;
      i++;
    }
  }
  for (size_t i = 0; i < SLOTS; i++) slot_free(&slots[i]);
  mi_collect(true);
  return 0;
}
