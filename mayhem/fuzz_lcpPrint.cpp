/*
 * libFuzzer harness for the LCP trace reader (what `tracePrint <file> lcp` runs): the input is the whole
 * LCP file. The reader exit()s on any file that breaks the format described in lcp.h (bad magic or
 * version, a length different from what the header describes, a request or block record outside the
 * limits the header states, ids not dense, a next-access outside the trace); libFuzzer reports an exit
 * as a crash (mayhem/known-findings/traceUtils_lcpPrint). The reader's contract is a well-formed file,
 * so the harness walks the file once with the checks lcp.c's _read_record/_read_block make and rejects
 * (-1) what they would exit on. Nothing is patched into shape: the seeds are valid files, and what gets
 * fuzzed is the header counts and the record and block fields within those rules.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <vector>

#include "libCacheSim/llmCostModel.h"
#include "libCacheSim/reader.h"
#include "libCacheSim/request.h"
#include "traceReader/customizedReader/lcp.h"
#include "trace_scratch.h"

/* true when the file satisfies every check lcp.c makes while reading it (lcp.c:_verify_lcp_header,
 * lcpReader_setup, _read_record, _read_block) */
static bool lcp_file_is_valid(const uint8_t *data, size_t size) {
  if (size < sizeof(lcp_trace_header_t)) return false;
  lcp_trace_header_t h;
  memcpy(&h, data, sizeof(h));
  const lcp_trace_stat_t *s = &h.stat;
  if (h.start_magic != LCP_TRACE_MAGIC || h.end_magic != LCP_TRACE_MAGIC || lcp_req_size(h.version) == 0)
    return false;
  if (s->n_req < 0 || s->n_block < 0 || s->n_unique_block < 0 || s->n_session < 0 || s->n_user < 0 ||
      s->max_blocks_per_req < 0 || s->n_type < 0 || s->n_type > LCP_MAX_TYPE)
    return false;
  const size_t req_size = lcp_req_size(h.version);
  size_t pos = sizeof(h);
  int64_t n_block_read = 0;
  uint64_t max_id = 0;
  for (int64_t i = 0; i < s->n_req; i++) {
    if (size - pos < req_size) return false;
    lcp_req_v1_t rec;
    memcpy(&rec, data + pos, sizeof(rec));
    pos += req_size;
    if ((int64_t)rec.n_blocks > s->max_blocks_per_req || (int64_t)rec.session_id > s->n_session ||
        (int64_t)rec.user_id > s->n_user || rec.type_id < -1 || rec.type_id >= s->n_type)
      return false;
    if (rec.start_time_us < 0 || rec.start_time_us > rec.complete_time_us) return false;
    int64_t next_access = 0;
    for (uint32_t b = 0; b < rec.n_blocks; b++) {
      if (size - pos < sizeof(lcp_block_t)) return false;
      lcp_block_t blk;
      memcpy(&blk, data + pos, sizeof(blk));
      pos += sizeof(blk);
      if (blk.block_id == 0 || blk.block_id > max_id + 1) return false;
      if (blk.block_id > max_id) max_id = blk.block_id;
      n_block_read++;
      next_access = (int64_t)((uint64_t)next_access + (uint64_t)blk.next_access_delta);
      if (next_access != -1 && (next_access <= n_block_read || next_access > s->n_block)) return false;
    }
  }
  return n_block_read == s->n_block && pos == size;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  scratch_init();
  return 0;
}

/* The reader never looks at stat.unused[], so its first word picks how the file is read:
 * bits 0-1 the cost model (the model strings llmCostModel.h lists, without the file-backed table),
 * bit 2 flat reading (read_one_req, what cachesim does) or request-level reading
 * (lcp_read_trace_req, what prefixsim does). The seeds cover every value. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!lcp_file_is_valid(data, size)) return -1;
  lcp_trace_header_t h;
  memcpy(&h, data, sizeof(h));
  const uint64_t mode = (uint64_t)h.stat.unused[0];
  static const char *const models[4] = {NULL, "position", "qwen3coder30b_blksz_16", "uniform"};
  reader_init_param_t rp = default_reader_init_params();
  rp.llm_cost_model = (char *)models[mode & 3];

  /* lcpReader_setup() exits when the cost model's largest cost does not fit cache_obj_t's int32
   * cost (lcp.c:105-114); the model's own max function tells whether it will. */
  llm_cost_model_t model;
  char err[256];
  if (!llm_cost_model_parse(rp.llm_cost_model, &model, err, sizeof(err))) return -1;
  const int64_t max_cost = llm_cost_model_max(&model, h.stat.max_blocks_per_req);
  llm_cost_model_free(&model);
  if (max_cost > INT32_MAX) return -1;

  scratch_write_trace(data, size);
  reader_t *reader = open_trace(SCRATCH_TRACE, LCP_TRACE, &rp);
  if (reader == NULL) return 0;
  if (mode & 4) {
    /* the array must hold max_blocks_per_req entries (lcp.h); no request has more than n_block */
    const size_t cap = (size_t)(h.stat.max_blocks_per_req < h.stat.n_block ? h.stat.max_blocks_per_req
                                                                           : h.stat.n_block) + 1;
    std::vector<uint64_t> ids(cap);
    std::vector<int64_t> next(cap);
    lcp_req_v1_t rec;
    while (lcp_read_trace_req(reader, &rec, ids.data(), next.data()) == 0) {
    }
  } else {
    request_t *req = new_request();
    while (read_one_req(reader, req) == 0) {
    }
    free_request(req);
  }
  (void)lcp_get_stat(reader);
  close_trace(reader);
  return 0;
}
