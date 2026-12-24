"""Command line entry point.

    python -m safetx.cli hash tx.json --chain-id 1 --safe 0x...
    python -m safetx.cli sigs 0x<hex blob>

`hash` prints the SafeTx hash a Safe will verify. `sigs` walks a packed
signature blob and reports structural problems before anything is broadcast.
Exit code is 1 when a check fails, so both commands work in CI.
"""

from __future__ import annotations

import argparse
import json
import sys

from .hash import SafeTx, safe_tx_hash
from .signatures import SignatureError, check_ordering, parse


def _load_tx(path: str) -> SafeTx:
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    data = raw.get("data") or raw.get("dataHex") or "0x"
    if isinstance(data, str):
        data = bytes.fromhex(data.removeprefix("0x")) if data not in ("0x", "") else b""
    return SafeTx(
        to=raw["to"],
        value=int(raw.get("value", 0)),
        data=data,
        operation=int(raw.get("operation", 0)),
        safe_tx_gas=int(raw.get("safeTxGas", 0)),
        base_gas=int(raw.get("baseGas", 0)),
        gas_price=int(raw.get("gasPrice", 0)),
        gas_token=raw.get("gasToken", "0x0000000000000000000000000000000000000000"),
        refund_receiver=raw.get("refundReceiver", "0x0000000000000000000000000000000000000000"),
        nonce=int(raw.get("nonce", 0)),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="safetx", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("hash", help="compute the SafeTx hash for a transaction file")
    h.add_argument("file")
    h.add_argument("--chain-id", type=int, required=True)
    h.add_argument("--safe", required=True)

    s = sub.add_parser("sigs", help="parse and validate a packed signature blob")
    s.add_argument("blob")

    args = parser.parse_args(argv)

    if args.cmd == "hash":
        tx = _load_tx(args.file)
        print(safe_tx_hash(tx, args.chain_id, args.safe))
        return 0

    raw = args.blob.removeprefix("0x")
    try:
        sigs = parse(bytes.fromhex(raw))
    except (ValueError, SignatureError) as exc:
        print(f"invalid blob: {exc}", file=sys.stderr)
        return 1
    problems = []
    for index, sig in enumerate(sigs):
        print(f"[{index}] {sig.kind} v={sig.v}"
              + (f" owner={sig.owner}" if sig.owner else "")
              + (f" offset={sig.offset}" if sig.offset is not None else ""))
        problems.extend(f"[{index}] {p}" for p in sig.problems)
    problems.extend(check_ordering(sigs))
    for p in problems:
        print(f"PROBLEM {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
