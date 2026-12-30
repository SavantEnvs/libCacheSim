# zstd trace reader: corrupt stream loops forever

`input` is a fuzz_zstdTrace input (byte 0 = selector, the rest a corrupted zstd stream of an
oracleGeneral trace); with `-timeout=5` libFuzzer reports a timeout, `fuzz_zstdTrace-standalone`
never returns (rc 124 under `timeout 10`).
`_decompress_from_buff` (traceReader/generalReader/zstdReader.c:106-114) only *warns* when
`ZSTD_decompressStream` returns an error, and returns OK without consuming input, so the caller
`zstd_reader_read_bytes` (zstdReader.c:187-190) loops on the same bytes forever. Any corrupt
frame in a `.zst` trace hangs the reader, so nearly every mutated input hangs and the target cannot
run: it is dropped from the Mayhem set; the harness is kept here as `fuzz_zstdTrace.c`
(build it like the other harnesses in mayhem/build.sh to reproduce). Fix: return an error status
when `ZSTD_isError(ret)`.
