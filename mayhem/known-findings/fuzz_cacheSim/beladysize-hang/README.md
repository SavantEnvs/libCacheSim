# BeladySize: eviction loops in chained_hashtable_rand_obj_v2

libFuzzer "timeout after 11 seconds" with the stack
`chained_hashtable_rand_obj_v2` (dataStructure/hashtable/chainedHashTableV2.c:309) <-
`BeladySize_to_evict` (cache/eviction/BeladySize.c:226) <- `BeladySize_evict` <- `cache_get_base`.
`chained_hashtable_rand_obj_v2` spins on `while (ptr_table[pos] == NULL)` until it finds a
non-empty bucket, so sampling from a table that holds no object never returns. "beladySize"
(the `algos[]` index right after "belady") is therefore not in the harness's algorithm list, so the
other algorithms keep being fuzzed; re-insert it there to reproduce.
