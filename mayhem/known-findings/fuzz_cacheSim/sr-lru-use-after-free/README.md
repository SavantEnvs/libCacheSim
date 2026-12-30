# SR_LRU use-after-free (CWE-416)

`input` is the crashing input from Mayhem run `savantenvs/libcachesim/fuzz-cachesim/1`
(sha256 `ab32467fae7a6cc817167ec8230e9b11c5eab8c106e32c456966448b1f107899`).

`SR_LRU_find` (`libCacheSim/cache/eviction/SR_LRU.c:194`) reads freed memory (heap-use-after-free, READ of 1 byte).
It is reached through the `cacheus` entry of `fuzz_cacheSim`: `Cacheus_get` (Cacheus.c:174) →
`cache_get_base` → `Cacheus_find` (Cacheus.c:207) → `SR_LRU_find`; Cacheus builds an internal SR_LRU (Cacheus.c:118).

Reproduce: `/mayhem/fuzz_cacheSim-standalone input`.
