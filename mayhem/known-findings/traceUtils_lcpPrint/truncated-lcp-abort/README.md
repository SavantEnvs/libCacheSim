# LCP reader aborts on a truncated file (CWE-20)

`input` is a crashing input from Mayhem run `savantenvs/libcachesim/traceutils-lcpprint/1`
(sha256 `f809d53a3244cedafe68f26ae6ada264d2069333f6f24f00a523e0a9983adcb5`): 8192 bytes whose header
describes 8276 bytes (1 request, 1 block).

`lcpReader_setup` (`libCacheSim/traceReader/customizedReader/lcp.c:133`) checks the file size against the header,
logs `ERROR` ("the file is truncated or corrupt") and `abort()`s, so any truncated or corrupt LCP file ends the
process. The call chain is `create_reader` (`bin/cli_reader_utils.c:372`) → `setup_reader` (`reader.c:207`) → `lcpReader_setup`.
It is a validation abort in library code, not a harness fault; the target is kept.

Reproduce: `/mayhem/traceUtils_tracePrint input lcp`.

The harness no longer reaches this abort: `fuzz_lcpPrint.cpp` walks the file with the checks `lcp.c` makes
(header, length, each request and block record) and rejects with `-1` a file the reader would exit on, as the reader's
contract is a well-formed file. That covers the `exit()` paths in `lcpReader_setup`, `_read_record` (`lcp.c:171`,
a record outside the header's limits) and `_read_block`.
