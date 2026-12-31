> **Latest release [v0.1.0-preview.3](https://github.com/pouriajamali/price-time-matching-core/releases/tag/v0.1.0-preview.3)** · [Exact tag source](https://github.com/pouriajamali/price-time-matching-core/tree/v0.1.0-preview.3) · [Verify downloads](PROVENANCE.md)

# Price-Time Matching Core

An offline C#/.NET library and CLI for replaying limit orders on one synthetic instrument. Use it to see why a resting order fills first and whether a size change moves it behind other orders at the same price. Two C# implementations and an independent Python model check the ordered trades and full ledger.

Maintained by [Pouria Jamali](https://github.com/pouriajamali) · MIT · [Contributing](CONTRIBUTING.md) · [Private security reports](SECURITY.md)

## Same price, different priority

A smaller or unchanged remaining quantity keeps the order's place. An increase sends the whole remaining order to the end of its price queue. A partial fill keeps its place, and a cancel removes the remaining order. In this example, every box shows the front-to-back queue at price 100.

```mermaid
flowchart LR
  A["Alpha → Bravo → Charlie<br/>After reduction and partial fill"]
  B["Bravo → Charlie → Alpha<br/>After Alpha increases"]
  C["Bravo → Alpha<br/>After Charlie cancels"]
  A --> B --> C
```

## Quickstart

Use .NET SDK **10.0.404** (runtime **10.0.15**) and Python 3.12 or later. Extract the signed source archive and run from the directory containing `PriceTimeMatching.slnx`. The source build uses the .NET runtime on your machine and resolves the pinned restore inputs.

```sh
dotnet restore PriceTimeMatching.slnx --locked-mode
dotnet build PriceTimeMatching.slnx -c Release --no-restore
dotnet src/Matching.Cli/bin/Release/net10.0/matching.dll run examples/resize-priority.jsonl resize-indexed indexed
dotnet src/Matching.Cli/bin/Release/net10.0/matching.dll run examples/resize-priority.jsonl resize-scan scan
python -B tools/check_resize.py resize-indexed resize-scan
```

Choose fresh output directories. The CLI exits **0** after completed replay, including recorded domain rejections. Exit **2** means the file, invocation, or run failed. The Python check exits **0** when both the independent model and the [fixed expected tape](examples/resize-priority.expected.json) agree with a completed replay. Across 22 commands, expect 13 accepted commands, nine rejections and five fills. In the middle sweep, Bravo fills four units before Alpha fills four, both at price 100.

- `events.jsonl` records the normalized input, result, ordered trades and state hash for each command.
- `final.json` contains the final ledger and resting priority arrays. `receipt.json` identifies the input bytes and build.
- [Upgrade guide and resize contract](docs/RESIZE.md) covers new input, ledger semantics and existing readers. The original [limit/cancel example](examples/priority.jsonl) is also available. Use an exact integer reader for general signed Int64 counters.

## Build, verify and report an issue

```sh
dotnet run --project tests/Matching.Tests/Matching.Tests.csproj -c Release --no-build --no-restore
```

The Release includes the matching library and CLI **as source**, with signed SHA-256 checksums. Previous previews retain their own packages and provenance. See the [matching contract](docs/CONTRACT.md), [runbook](docs/RUNBOOK.md) and [release notes](docs/RELEASE.md). Use [GitHub Issues](https://github.com/pouriajamali/price-time-matching-core/issues) for questions or bugs.

This preview is bounded to one caller, one synthetic instrument and a fresh in-memory replay. The CLI caps input at 8 MiB, rows at 4,096 UTF-8 bytes and runs at 20,000 commands. Price changes, live market access, durable recovery, venue conformance and latency or profitability evidence are outside the preview's scope. GitHub Actions is disabled for this release.
