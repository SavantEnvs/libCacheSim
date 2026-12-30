# TraceAnalyzer::run() signed integer overflow (CWE-190)

`input` is an oracleGeneral trace from Mayhem run `savantenvs/libcachesim/fuzz-traceanalyzer/1`
(sha256 `084faf84eb9b11b0be740b2d03b9f0f3e072477cf22e8490d7f676def02ac19f`).

`traceAnalyzer::TraceAnalyzer::run()` (`libCacheSim/traceAnalyzer/analyzer.cpp:119`) computes an `int` product
(`14316558 * 300`) that overflows; UBSan halts.

Reproduce: `/mayhem/traceAnalyzer input oracleGeneral --all -o az_out` (from a writable directory).
