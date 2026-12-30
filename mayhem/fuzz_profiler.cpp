/**
 * libFuzzer target for the miss-ratio-curve code: the multi-size simulator with a trace sampler
 * (spatial, temporal or SHARDS), the exact LRU miss-ratio curve, and the SHARDS and MiniSim MRC
 * profilers.
 *
 * Input: byte 0 = which of the four, byte 1 = sampler type and ratio, byte 2 = cache algorithm and
 * sizes, then the trace file as oracleGeneral records, written to a private scratch directory.
 * Parameters are valid ones: the samplers abort on a ratio over 0.5 (sampling.h contract), the
 * profiler parameter parsers exit on a bad string, so the parameter structs are filled directly.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "libCacheSim/cache.h"
#include "libCacheSim/evictionAlgo.h"
#include "libCacheSim/profilerLRU.h"
#include "libCacheSim/reader.h"
#include "libCacheSim/sampling.h"
#include "libCacheSim/simulator.h"
#include "mrcProfiler/mrcProfiler.h"
#include "trace_scratch.h"

static const char *const algos[] = {"lru", "fifo", "clock", "s3fifo", "sieve", "arc", "twoq", "slru"};

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  scratch_init();
  return 0;
}

static sampler_t *make_sampler(uint8_t b) {
  const double ratio = 1.0 / (2 + (b >> 2) % 60); /* in (0, 0.5] */
  switch (b & 3) {
    case 0: return NULL;
    case 1: return create_spatial_sampler(ratio);
    case 2: return create_temporal_sampler(ratio);
    default: return create_SHARDS_sampler(ratio);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4 + 24) return -1;
  const uint8_t mode = data[0] & 3, sampler_sel = data[1], cfg = data[2];
  scratch_write_trace(data + 3, size - 3);

  reader_init_param_t rp = default_reader_init_params();
  const char *algo = algos[cfg & 7];
  const uint64_t base = 1 + (cfg >> 3);

  if (mode == 0) { /* simulate_at_multi_sizes, with a sampler */
    rp.sampler = make_sampler(sampler_sel);
    reader_t *reader = open_trace(SCRATCH_TRACE, ORACLE_GENERAL_TRACE, &rp);
    common_cache_params_t cc = default_common_cache_params();
    cc.cache_size = base * 1000;
    cc.hashpower = 10;
    cache_t *cache = create_cache_by_name(algo, cc, NULL);
    const uint64_t sizes[3] = {base * 100, base * 1000, base * 10000};
    cache_stat_t *res = simulate_at_multi_sizes(reader, cache, 3, sizes, NULL, 0.0, 0, 1, false);
    free(res);
    cache->cache_free(cache);
    close_trace(reader);
    /* the reader's clones (one per simulation thread) are made from this sampler, so it outlives them */
    if (rp.sampler != NULL) rp.sampler->free(rp.sampler);
  } else if (mode == 1) { /* exact LRU miss-ratio curve */
    reader_t *reader = open_trace(SCRATCH_TRACE, ORACLE_GENERAL_TRACE, &rp);
    double *curve = get_lru_obj_miss_ratio_curve(reader, 1 + base);
    g_free(curve);
    close_trace(reader);
  } else { /* SHARDS / MiniSim profilers */
    reader_t *reader = open_trace(SCRATCH_TRACE, ORACLE_GENERAL_TRACE, &rp);
    mrcProfiler::mrc_profiler_params_t params;
    memset(&params.shards_params, 0, sizeof(params.shards_params));
    memset(&params.minisim_params, 0, sizeof(params.minisim_params));
    params.profile_size = {(size_t)base * 100, (size_t)base * 1000, (size_t)base * 10000};
    params.profile_wss_ratio = {};
    params.cache_algorithm_str = algo;
    const double rate = 1.0 / (1 + (sampler_sel >> 1) % 64);
    mrcProfiler::mrc_profiler_e type;
    if (mode == 2) {
      type = mrcProfiler::SHARDS_PROFILER;
      params.shards_params.enable_fix_size = sampler_sel & 1;
      params.shards_params.sample_size = 1 + (sampler_sel >> 1);
      params.shards_params.sample_rate = rate;
      params.shards_params.salt = cfg;
    } else {
      type = mrcProfiler::MINISIM_PROFILER;
      params.minisim_params.sample_rate = rate;
      params.minisim_params.thread_num = 1;
    }
    mrcProfiler::MRCProfilerBase *profiler =
        mrcProfiler::create_mrc_profiler(type, reader, "mrc_out", params);
    profiler->run();
    profiler->print("mrc_print");
    delete profiler;
    close_trace(reader);
  }
  return 0;
}
