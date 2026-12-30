# Binary reader: NaN cast to int64 in read_data

With a field format containing `f` or `d` (`"<dQi"`: time as a double), `read_data`
(traceReader/generalReader/binary.c:213-215) does `(int64_t)(*(double *)src)`; a NaN/inf/out-of-range
value is UB (UBSan: "-nan is outside the range of representable values of type 'long'").
`input` is the fuzz_traceFormats input (selector 0xa0 = BIN_TRACE + format `<dQi`, then one record).
Those two formats (`<dQi`, `<fLc`) are not in the harness's `fmts[]` so the other formats and
readers keep being fuzzed; add them back to reproduce. Fix: clamp or reject non-finite values before the cast.
