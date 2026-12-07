/* libFuzzer harness: arenas, heap visiting and statistics.
   Once per process it reserves a small exclusive OS arena (mi_reserve_os_memory_ex) and hands
   mimalloc an mmap'd region as a second exclusive arena (mi_manage_os_memory_ex). Each input
   creates heaps in those arenas (mi_heap_new_in_arena) or plain heaps, runs alloc/free ops on
   them, checks mi_heap_contains / mi_heap_visit_blocks (visited live blocks must equal the
   harness's own count), purges (mi_arenas_purge), renders stats JSON into a buffer of fuzzed
   size (mi_heap_stats_get_json, mi_stats_get_json), and finally deletes or destroys the heaps.
   State kept on purpose: the two arenas (created once; every heap living in them is destroyed
   or deleted at the end of each input, so they are empty again). The process-wide statistics
   that the stats JSON renders are reset (mi_stats_reset) at the start of every input, so the
   JSON's length (and its truncation at the fuzzed buffer size) depends only on this input. */
#include <sys/mman.h>
#include <mimalloc.h>
#include <mimalloc-stats.h>
#include "common.h"

#define HEAPS 4
#define SLOTS 128
#define MAX_SIZE_LOG 21
#define ARENA_SIZE ((size_t)64 << 20)

typedef struct slot_s { uint8_t* p; size_t size; uint8_t fill; int heap; } slot_t;

static mi_arena_id_t arena_os, arena_managed;
static bool have_os, have_managed;

static void init_arenas(void) {
  static bool done = false;
  if (done) return;
  done = true;
  have_os = (mi_reserve_os_memory_ex(ARENA_SIZE, true, false, true, &arena_os) == 0);
  void* region = mmap(NULL, ARENA_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (region != MAP_FAILED) {
    have_managed = mi_manage_os_memory_ex(region, ARENA_SIZE, true, false, true, -1, true, &arena_managed);
  }
}

typedef struct visit_s { size_t blocks; } visit_t;

// Every visited block must lie inside its area's committed range, and its usable size must fit
// in the block size the area reports.
static bool visitor(const mi_heap_t* heap, const mi_heap_area_t* area, void* block, size_t block_size, void* arg) {
  (void)heap;
  visit_t* v = (visit_t*)arg;
  if (block != NULL) {
    v->blocks++;
    const uint8_t* b = (const uint8_t*)block;
    const uint8_t* start = (const uint8_t*)area->blocks;
    CHECK(b >= start && b < start + area->committed);
    CHECK(mi_usable_size(block) <= block_size);
  }
  return true;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t len) {
  init_arenas();
  mi_stats_reset();
  mi_heap_t* heaps[HEAPS];
  slot_t slots[SLOTS];
  memset(slots, 0, sizeof(slots));
  fz_in_t in = { data, len };
  for (int h = 0; h < HEAPS; h++) {
    uint8_t kind = fz_u8(&in) % 3;
    heaps[h] = NULL;
    if (kind == 1 && have_os) heaps[h] = mi_heap_new_in_arena(arena_os);
    else if (kind == 2 && have_managed) heaps[h] = mi_heap_new_in_arena(arena_managed);
    if (heaps[h] == NULL) heaps[h] = mi_heap_new();
    CHECK(heaps[h] != NULL);
  }
  while (in.len > 0) {
    const uint8_t op = fz_u8(&in) % 10;
    slot_t* s = &slots[fz_u8(&in) % SLOTS];
    const uint8_t fill = fz_u8(&in);
    const int h = fill % HEAPS;
    switch (op) {
      case 0: case 1: case 2: { // allocate in a heap
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        if (s->p) { CHECK(fz_is_filled(s->p, s->size, s->fill)); mi_free(s->p); s->p = NULL; }
        uint8_t* p = (op == 2) ? (uint8_t*)mi_heap_malloc_aligned(heaps[h], size, (size_t)1 << (fz_u8(&in) % 14))
                               : (uint8_t*)mi_heap_malloc(heaps[h], size);
        if (p == NULL) break;
        CHECK(mi_heap_contains(heaps[h], p));
        memset(p, fill, size);
        s->p = p; s->size = size; s->fill = fill; s->heap = h;
        break;
      }
      case 3: { // realloc in its own heap
        if (s->p == NULL) break;
        size_t size = fz_size(&in, MAX_SIZE_LOG);
        CHECK(fz_is_filled(s->p, s->size, s->fill));
        uint8_t* q = (uint8_t*)mi_heap_realloc(heaps[s->heap], s->p, size);
        if (q == NULL) break;
        CHECK(fz_is_filled(q, s->size < size ? s->size : size, s->fill));
        memset(q, fill, size);
        s->p = q; s->size = size; s->fill = fill;
        break;
      }
      case 4: { // visit: number of visited blocks must equal live slots in that heap
        visit_t v = { 0 };
        size_t expect = 0;
        for (size_t i = 0; i < SLOTS; i++) if (slots[i].p && slots[i].heap == h) expect++;
        CHECK(mi_heap_visit_blocks(heaps[h], true, visitor, &v));
        CHECK(v.blocks == expect);
        break;
      }
      case 5: mi_heap_collect(heaps[h], fill & 1); break;
      case 6: mi_arenas_purge(); break;
      case 7: { // stats JSON into a fuzzed-size buffer
        size_t bufsize = fz_u16(&in) % 8192;
        char* buf = (char*)malloc(bufsize + 1);
        char* j = (fill & 1) ? mi_heap_stats_get_json(heaps[h], bufsize, buf) : mi_stats_get_json(bufsize, buf);
        // buf_size 0: mimalloc allocates the result (free with mi_free); otherwise it writes into buf
        if (j != NULL) {
          CHECK(j[0] == '{' || bufsize < 2);
          if (bufsize == 0) mi_free(j); else { CHECK(j == buf); CHECK(strlen(j) < bufsize); }
        }
        free(buf);
        break;
      }
      case 8: { // contains on a block of another heap
        if (s->p) CHECK(mi_heap_contains(heaps[s->heap], s->p));
        break;
      }
      default:
        if (s->p) { CHECK(fz_is_filled(s->p, s->size, s->fill)); mi_free(s->p); s->p = NULL; }
        break;
    }
  }
  const uint8_t how = fz_u8(&in);
  for (int h = 0; h < HEAPS; h++) {
    if ((how >> h) & 1) {
      mi_heap_destroy(heaps[h]);
      for (size_t i = 0; i < SLOTS; i++) if (slots[i].p && slots[i].heap == h) slots[i].p = NULL;
    } else {
      for (size_t i = 0; i < SLOTS; i++) if (slots[i].p && slots[i].heap == h) { mi_free(slots[i].p); slots[i].p = NULL; }
      mi_heap_delete(heaps[h]);
    }
  }
  mi_collect(true);
  return 0;
}
