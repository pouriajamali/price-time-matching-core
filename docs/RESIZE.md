# Resize a resting order

`resize` sets the **remaining** open quantity. Use the same order ID and supply a positive integer target from 1 to 1,000,000 inclusive. Side and price must be absent or null.

```json
{"kind":"resize","orderId":"alpha","quantity":7}
```

| Target relative to open quantity | Queue effect | Ledger effect |
| --- | --- | --- |
| Smaller | Keeps its current place | The difference counts as cancelled quantity |
| Equal | Keeps its current place | Order quantities stay the same |
| Larger | Joins the tail at its existing price with its entire new open quantity | The difference adds to accepted quantity |
| Remove the order using `cancel` | Leaves the queue | The remaining quantity counts as cancelled |

Every accepted resize advances the command sequence, including an equal-size resize. It returns `ACCEPTED / RESIZE` with an empty trade list. A partial fill preserves the maker's current priority. Only a later crossing limit order can trade, including at an equal price, and its fills use each resting order's price. Better prices still precede worse prices across queues.

Unknown IDs reject with `UNKNOWN_ID`. Filled and cancelled IDs reject with `NOT_RESTING`, and their IDs remain reserved. Zero (use `cancel`), negative or oversized targets, absent quantity, or non-null side or price reject with `INVALID_COMMAND`. Malformed wire types such as numeric strings, fractional numbers or out-of-Int64 numbers deny the entire input file. Sequence and arithmetic exhaustion are atomic rejections. Resize consumes neither a new resting slot nor a new lifetime ID. The bound applies to open quantity per resize; gross accepted quantity accumulates across increases and remains subject to checked Int64 accounting.

## Expected fills

[Example input](../examples/resize-priority.jsonl) · [Machine-readable expectations](../examples/resize-priority.expected.json)

| Trade ID | Resting maker | Incoming taker | Price ticks | Units |
| --- | --- | --- | ---: | ---: |
| `7:1` | Alpha | Take one | 100 | 2 |
| `11:1` | Bravo | Take two | 100 | 4 |
| `11:2` | Alpha | Take two | 100 | 4 |
| `12:1` | Alpha | Take three | 100 | 2 |
| `12:2` | Far | Take three | 101 | 1 |

Alpha starts first and stays first after shrinking and taking a partial fill. Growing from three open units to seven sends Alpha behind Bravo and Charlie at price 100. A subsequent reduction to six preserves Alpha's new position. Charlie then cancels. This leaves Bravo ahead of Alpha when Take two arrives. Take three finishes Alpha at 100 before matching Far at its resting price of 101.

## Upgrade from preview.2

Build the [current source](../README.md#quickstart) with .NET SDK 10.0.404, the same pin as preview.2. Existing limit and cancel histories keep their event and ledger shape and their state hashes. Running `resize` requires preview.3 in both the engine and the Python reference.

- Input still uses `Command` with `kind`, `orderId` and optional fields. `OrderView.AcceptedSequence` continues to mean original order admission.
- Readers should accept the optional Int64 `prioritySequence` on a ledger row. It appears after the first increase and records the last increase, including on a closed order. When absent, use `acceptedSequence` for effective FIFO priority. The canonical ledger hash appends this value only when present.
- Use `acceptedQuantity = remainingQuantity + executedQuantity + cancelledQuantity` per order. Gross `acceptedQuantity` can rise after an increase and `cancelledQuantity` can rise after a decrease. Keep exact integer arithmetic.
- Inspect `bidPriority` and `askPriority` for current queue order, and the order of `trades` within each event for actual fills. The independent model compares both, alongside the literal expected tape.
