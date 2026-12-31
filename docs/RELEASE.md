# Price-Time Matching Core release notes

## v0.1.0-preview.3

The signed source release adds remaining-quantity adjustments for resting orders. A decrease or equal-size update preserves queue position. An increase moves the whole resting order to the end of its price queue. The synthetic replay supplies an exact fill tape, an independent Python check and machine-readable results from both C# engines.

See the [upgrade guide](RESIZE.md), [source quickstart](../README.md#quickstart) and [checksum verification](../PROVENANCE.md). The archived source is the release asset alongside the checksum and signature. Validation is local and uses the existing .NET SDK 10.0.404 and runtime 10.0.15 pins.

## Earlier native previews

The [v0.1.0-preview.2](https://github.com/pouriajamali/price-time-matching-core/releases/tag/v0.1.0-preview.2) release provides the earlier native packages and bounded capacity-model checks.

### v0.1.0-preview.1

Published packages require exact-commit native build/test/package jobs, signed tag/checksums and actual downloadable archive verification. A prepared pipeline or local candidate is separate evidence.

Includes a deterministic one-instrument limit/cancel core, safe scan baseline and indexed alternative, independent per-command Python oracle, strict bounded JSONL adapter, user demo, Windows/Linux self-contained packages and source. No persistent book, external connection, market order, replace, self-trade prevention, venue conformance, latency improvement or profitability claim.

Final byte-framing hardening rejects a terminal bare CR without LF instead of trimming it as a line delimiter. Sixteen native regressions preserve valid LF/CRLF/final EOF forms and check multi-row and exact UTF-8 byte boundaries. The matching library, data contract and limits are unchanged; the prior local framing counterexample and red/green receipts are retained separately.

Application uses BCL only; the shipped .NET 10.0.14 runtime retains full original notices and raw signed NuGet SHA512 in SPDX 2.3, separately from normalized restore contentHash. xUnit 4.0.3 is test-only. Initial uncommitted numeric-string coercion failure is preserved privately and repaired with strict number handling before the candidate.
