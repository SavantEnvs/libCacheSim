/*
 * libFuzzer harness for traceConv: the input is an oracleGeneral trace, converted to lcs_v3 (the
 * conversion `traceConv <file> oracleGeneral -o out --output-format lcs_v3` does). The first byte picks
 * the remove-size-change option. The converter is compiled in from libCacheSim/bin/traceUtils.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "internal.hpp"
#include "libCacheSim/reader.h"
#include "trace_scratch.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  scratch_init();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1 + 24) return -1;
  const bool remove_size_change = data[0] & 1;
  /* convert_to_lcs() exit()s when no request is left after it drops the zero-size ones
   * (traceConvLCS.cpp:73-77), so its precondition is a trace with at least one non-zero-size request.
   * oracleGeneral records are 24 bytes: u32 clock_time, u64 obj_id, u32 obj_size, i64 next_access. */
  bool has_sized_req = false;
  for (size_t off = 1; off + 24 <= size; off += 24) {
    uint32_t obj_size;
    memcpy(&obj_size, data + off + 12, sizeof(obj_size));
    if (obj_size != 0) {
      has_sized_req = true;
      break;
    }
  }
  if (!has_sized_req) return -1;
  scratch_write_trace(data + 1, size - 1);
  reader_init_param_t rp = default_reader_init_params();
  reader_t *reader = open_trace(SCRATCH_TRACE, ORACLE_GENERAL_TRACE, &rp);
  if (reader == NULL) return 0;
  traceConv::convert_to_lcs(reader, "conv_out", false, remove_size_change, 3);
  close_trace(reader);
  return 0;
}
