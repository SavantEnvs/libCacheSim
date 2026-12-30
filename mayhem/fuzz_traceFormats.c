/**
 * libFuzzer target for the trace readers upstream's fuzz_traceReader does not cover:
 * the generic binary reader (with a field-format string), twr, twrNS and valpin. The first byte picks the reader (and, for the binary
 * reader, the field format); the rest is the trace file, written to a temporary file
 * under $TMPDIR and read request by request through the public reader API.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libCacheSim/reader.h"
#include "libCacheSim/request.h"

#define MAX_REQ_PER_INPUT 100000

static char trace_path[4096];
static int trace_fd = -1;

static void remove_trace_file(void) {
  if (trace_fd >= 0) {
    close(trace_fd);
    unlink(trace_path);
  }
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  const char *tmp = getenv("TMPDIR");
  snprintf(trace_path, sizeof(trace_path), "%s/libCacheSim_fmt_XXXXXX",
           (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp");
  trace_fd = mkstemp(trace_path);
  if (trace_fd < 0) {
    perror("mkstemp");
    abort();
  }
  atexit(remove_trace_file);
  return 0;
}

static void write_all(const uint8_t *p, size_t len) {
  while (len > 0) {
    ssize_t n = write(trace_fd, p, len);
    if (n <= 0) {
      perror("write");
      abort();
    }
    p += n;
    len -= (size_t)n;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* the readers mmap the trace, which fails (abort) on an empty file */
  if (size < 2) return -1;
  const uint8_t selector = data[0];
  const uint8_t *body = data + 1;
  const size_t body_len = size - 1;

  /* vscsi and the oracle twr/twrNS readers are left out: vscsi aborts on files under
   * 2 * sizeof(trace_v2_record_t) bytes or of unknown version (vscsi.h), and oracleTwrBin.h
   * aborts unconditionally ("this struct is not correct"). */
  static const trace_type_e types[] = {BIN_TRACE, TWR_TRACE, TWRNS_TRACE,
                                       VALPIN_TRACE};
  /* no `f`/`d` fields: read_data casts a NaN double to int64 (UB), see known-findings/ */
  static const char *const fmts[] = {"<IIQ", "<QQI", "<IQIq", "<III", "<HHB"};
  const trace_type_e trace_type =
      types[(selector & 0x0f) % (sizeof(types) / sizeof(types[0]))];

  reader_init_param_t params = default_reader_init_params();
  params.ignore_size_zero_req = (selector & 0x10) != 0;
  if (trace_type == BIN_TRACE) {
    params.binary_fmt_str =
        (char *)fmts[(selector >> 5) % (sizeof(fmts) / sizeof(fmts[0]))];
    params.time_field = 1;
    params.obj_id_field = 2;
    params.obj_size_field = 3;
  }

  if (ftruncate(trace_fd, 0) != 0 || lseek(trace_fd, 0, SEEK_SET) != 0) {
    perror("reset trace file");
    abort();
  }
  write_all(body, body_len);

  reader_t *reader = open_trace(trace_path, trace_type, &params);
  request_t *req = new_request();
  int64_t n_req = 0;
  while (n_req < MAX_REQ_PER_INPUT && read_one_req(reader, req) == 0) n_req++;
  free_request(req);
  close_trace(reader);
  return 0;
}
