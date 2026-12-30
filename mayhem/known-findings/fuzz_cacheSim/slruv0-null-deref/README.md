# SLRUv0: null dereference in SLRUv0_cool

`create_cache_by_name("slruv0", ...)` followed by `get()` of a few requests reaches
`SLRUv0_cool` (cache/eviction/SLRUv0.c:422) -> `copy_cache_obj_to_request(req, NULL)`
(cacheObj.h:239): UBSan "member access within null pointer". `SLRUv0_find` (SLRUv0.c:207)
calls it with the tail of an LRU segment that is empty.

`input` was found by `fuzz_cacheSim` while `"slruv0"` was still in `algos[]` (byte 0 is an index
into that list, so the file only reproduces against the first committed 36-entry list). To
reproduce today: put `"slruv0"` at index 29 (and `"beladySize"` at index 21) back into `algos[]`, or
create the cache by name and replay the same requests. The algorithm is left out of the target so
the other algorithms keep being fuzzed.
