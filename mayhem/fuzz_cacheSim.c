/**
 * libFuzzer target for the cache simulation core: build a cache by algorithm name
 * (the same registry the cachesim CLI uses), then feed it requests decoded from the
 * input through cache->get(). This reaches the eviction code of ~30 algorithms
 * (TwoQ, LRU, S3-FIFO, ARC, SLRU, Belady, ...), including the code upstream's fixes
 * for TwoQ with an empty LRU and the LRU head after the last eviction touched.
 *
 * Input: byte 0 = algorithm, bytes 1-2 = cache size ((v + 1) * 64 bytes), then
 * 8-byte records: id (u16), size (u16, +1), next_access_vtime delta (u16), op/ttl (u16).
 * Only valid, default algorithm parameters are used: an unparsable parameter string is
 * reported by the library with abort(), which is not what this target looks for.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "libCacheSim/cache.h"
#include "libCacheSim/evictionAlgo.h"
#include "libCacheSim/request.h"

#define MAX_REQ_PER_INPUT 4096

static const char *const algos[] = {
    "fifo",   "lru",     "twoq",  "arc",      "clock",      "s3fifo",
    "slru",   "lfu",     "lfuda", "sieve",    "lirs",       "cacheus",
    "lecar",  "mq",      "qdlp",  "wtinyLFU", "gdsf",       "lhd",
    "hyperbolic", "random", "belady", "clockpro", "CAR",
    "fifo-merge", "size", "mru",  "lru-k",    "s3fifov0",
    "arcv0",  "RandomLRU", "randomTwo", "clock2qplus", "lfucpp", "merlin"};

static const req_op_e ops[] = {OP_GET, OP_GET, OP_GET, OP_SET,
                               OP_GET, OP_DELETE, OP_GET, OP_UPDATE};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 3) return -1;
  const char *name = algos[data[0] % (sizeof(algos) / sizeof(algos[0]))];
  uint64_t cache_size = ((uint64_t)(data[1] | (data[2] << 8)) + 1) * 64;
  data += 3;
  size -= 3;

  common_cache_params_t cc_params = default_common_cache_params();
  cc_params.cache_size = cache_size;
  cc_params.hashpower = 10; /* the tables grow on demand; keep creation cheap */

  cache_t *cache = create_cache_by_name(name, cc_params, NULL);
  if (cache == NULL) return -1;

  request_t *req = new_request();
  size_t n_req = 0;
  for (; size >= 8 && n_req < MAX_REQ_PER_INPUT; data += 8, size -= 8, n_req++) {
    uint16_t id, osz, nxt, opttl;
    memcpy(&id, data, 2);
    memcpy(&osz, data + 2, 2);
    memcpy(&nxt, data + 4, 2);
    memcpy(&opttl, data + 6, 2);
    req->clock_time = (int64_t)n_req;
    req->obj_id = id;
    req->obj_size = (int64_t)osz + 1;
    req->next_access_vtime = (nxt == 0) ? INT64_MAX : (int64_t)n_req + nxt;
    req->op = ops[opttl & 7];
    req->ttl = (int32_t)(opttl >> 3);
    req->n_req = n_req;
    req->valid = true;
    cache->get(cache, req);
  }
  free_request(req);
  cache->cache_free(cache);
  return 0;
}
