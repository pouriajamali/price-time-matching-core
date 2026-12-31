"""Check the resize example against a fixed fill tape and the independent model."""

import argparse
import json
from pathlib import Path

from oracle import require, verify


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="+", help="Completed resize example replay directories")
    args = parser.parse_args()
    examples = Path(__file__).resolve().parents[1] / "examples"
    fixture = examples / "resize-priority.jsonl"
    expected = json.loads((examples / "resize-priority.expected.json").read_text(encoding="utf-8"))

    for output in args.output:
        model = verify(fixture, output)
        rows = [json.loads(row) for row in (output / "events.jsonl").read_text(encoding="utf-8").splitlines()]
        fills = [trade for row in rows for trade in row["result"]["trades"]]
        rejected = {str(row["inputIndex"]): row["result"]["reason"]
                    for row in rows if row["result"]["status"] == "REJECTED"}
        final = json.loads((output / "final.json").read_text(encoding="utf-8"))
        require(fills == expected["fills"], "Fixed fill tape mismatch")
        require(rejected == expected["rejectionsByInputRow"], "Fixed rejection tape mismatch")
        require(all(model[key] == expected[key] for key in ("commands", "accepted", "rejected")),
                "Fixed command counts mismatch")
        require(all(final[key] == value for key, value in expected["final"].items()), "Fixed final totals mismatch")
        require(all(row["stateHash"] == previous["stateHash"]
                    for previous, row in zip(rows, rows[1:]) if row["result"]["status"] == "REJECTED"),
                "A rejection changed state")
        print(json.dumps({**model, "status": "PASS_MODEL_AND_FIXED_RESIZE_TAPE", "orderedFills": fills}))


if __name__ == "__main__":
    main()
