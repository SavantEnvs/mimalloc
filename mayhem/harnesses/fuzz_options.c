/* AFL/file-input harness: MIMALLOC_* environment option parsing (src/util/options.c).
   mimalloc reads its options from the environment once per process, so this harness takes one
   input file per process (argv[1]): each line is NAME=VALUE; it is exported as MIMALLOC_NAME
   (or verbatim if NAME already starts with MIMALLOC_) BEFORE the first mimalloc call. The library
   object is built with -DMI_PRIM_HAS_PROCESS_ATTACH (mayhem/build.sh) so upstream's load-time
   constructor does not read the options before main; they are read lazily, after the setenv()s. Then it
   reads every option (mi_option_get / mi_option_get_size / mi_option_is_enabled), prints them
   via mi_options_print_out into a sink, and does a few allocations so the parsed values are used. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mimalloc.h>

static void sink(const char* msg, void* arg) { size_t* n = (size_t*)arg; *n += strlen(msg); }

int main(int argc, char** argv) {
  if (argc < 2) { fprintf(stderr, "usage: %s <input>\n", argv[0]); return 2; }
  FILE* f = fopen(argv[1], "rb");
  if (f == NULL) { perror("fopen"); return 2; }
  static char buf[1 << 16];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = 0;
  char* save = NULL;
  int count = 0;
  for (char* line = strtok_r(buf, "\n", &save); line != NULL && count < 64; line = strtok_r(NULL, "\n", &save)) {
    char* eq = strchr(line, '=');
    if (eq == NULL || eq == line) continue;
    *eq = 0;
    char name[512];
    if (strncmp(line, "MIMALLOC_", 9) == 0) snprintf(name, sizeof(name), "%s", line);
    else snprintf(name, sizeof(name), "MIMALLOC_%s", line);
    setenv(name, eq + 1, 1);
    count++;
  }
  size_t total = 0;
  for (int o = 0; o < (int)_mi_option_last; o++) {
    total += (size_t)mi_option_get((mi_option_t)o);
    total += mi_option_get_size((mi_option_t)o);
    total += mi_option_is_enabled((mi_option_t)o);
  }
  size_t out = 0;
  mi_options_print_out(sink, &out);
  void* ps[16];
  for (int i = 0; i < 16; i++) { ps[i] = mi_malloc((size_t)1 << i); if (ps[i]) memset(ps[i], i, (size_t)1 << i); }
  for (int i = 0; i < 16; i++) mi_free(ps[i]);
  mi_collect(true);
  printf("options=%zu printed=%zu\n", total, out);
  return 0;
}
