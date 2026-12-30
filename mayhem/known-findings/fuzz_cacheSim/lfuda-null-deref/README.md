# LFUDA null dereference (CWE-476)

`input` is a crashing input from Mayhem run `savantenvs/libcachesim/fuzz-cachesim/2`
(sha256 `5c03bbd53c0b6c8ea470deaa0d411d3f3f46959282a2ddb5ac8358f4ab1ea4c3`).

`remove_obj_from_list` (`libCacheSim/include/libCacheSim/cacheObj.h:298`) dereferences NULL, called from
`LFUDA_evict` (`cache/eviction/LFUDA.c:268`) via `cache_get_base` (`cache/cache.c:324`).

Reproduce: `/mayhem/fuzz_cacheSim-standalone input`.
