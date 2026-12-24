"""Parsing and validation of Safe's packed signature blob.

Safe packs one 65-byte record per signature: r (32) | s (32) | v (1). The value
of v selects the signature *type*, which is where integrators get it wrong:

  v = 0   contract signature (EIP-1271): r is an offset, from the start of the
          signatures blob, to a 32-byte length followed by the signature bytes.
  v = 1   approved hash: r is the owner address, s must be zero.
  v > 30  eth_sign: v - 4 is the recovery id and the hash is the EIP-191
          personal-message hash of the SafeTx hash.
  27 / 28 plain ECDSA over the SafeTx hash.

Safe additionally requires signatures to be ordered by ascending owner address
when using the default (non-threshold-1) path, so a blob that is valid but
unsorted will revert at execution time.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

RECORD = 65

ECDSA = "ecdsa"
ETH_SIGN = "eth_sign"
APPROVED_HASH = "approved_hash"
CONTRACT = "contract_signature"


@dataclass
class Signature:
    kind: str
    v: int
    r: str
    s: str
    owner: Optional[str] = None
    offset: Optional[int] = None
    data: Optional[bytes] = None
    problems: List[str] = field(default_factory=list)


class SignatureError(ValueError):
    pass


def _addr_from_word(word: bytes) -> str:
    return "0x" + word[12:].hex()


def parse(signatures: bytes) -> List[Signature]:
    """Parse a packed signature blob. Raises SignatureError if it cannot be walked."""
    if len(signatures) < RECORD:
        raise SignatureError(f"blob length {len(signatures)} is shorter than one record")
    out: List[Signature] = []
    # Records are 65 bytes each. Contract-signature payloads are appended after
    # the last record, so the blob as a whole is not required to be a multiple
    # of 65: the walk stops once fewer than 65 bytes remain.
    for i in range(0, len(signatures) - RECORD + 1, RECORD):
        rec = signatures[i : i + RECORD]
        r, s, v = rec[:32], rec[32:64], rec[64]
        if v == 0:
            offset = int.from_bytes(r, "big")
            sig = Signature(kind=CONTRACT, v=v, r="0x" + r.hex(), s="0x" + s.hex(), offset=offset)
            if s != b"\x00" * 32:
                sig.problems.append("contract signature has non-zero s word")
            if offset + 32 > len(signatures):
                sig.problems.append(f"contract signature offset {offset} is outside the blob")
            else:
                length = int.from_bytes(signatures[offset : offset + 32], "big")
                start, end = offset + 32, offset + 32 + length
                if end > len(signatures):
                    sig.problems.append(
                        f"contract signature length {length} runs past the end of the blob"
                    )
                else:
                    sig.data = signatures[start:end]
        elif v == 1:
            sig = Signature(kind=APPROVED_HASH, v=v, r="0x" + r.hex(), s="0x" + s.hex(),
                            owner=_addr_from_word(r))
            if s != b"\x00" * 32:
                sig.problems.append("approved-hash signature has non-zero s word")
        elif v > 30:
            sig = Signature(kind=ETH_SIGN, v=v, r="0x" + r.hex(), s="0x" + s.hex())
            if v - 4 not in (27, 28):
                sig.problems.append(f"eth_sign record has v={v}, expected 31 or 32")
        elif v in (27, 28):
            sig = Signature(kind=ECDSA, v=v, r="0x" + r.hex(), s="0x" + s.hex())
        else:
            sig = Signature(kind="unknown", v=v, r="0x" + r.hex(), s="0x" + s.hex())
            sig.problems.append(f"v={v} is not a valid Safe signature type")
        out.append(sig)
    return out


def check_ordering(sigs: List[Signature]) -> List[str]:
    """Safe requires ascending owner address order for the default path."""
    owners = [s.owner for s in sigs if s.owner]
    problems = []
    for prev, cur in zip(owners, owners[1:]):
        if int(prev, 16) >= int(cur, 16):
            problems.append(f"owners not in ascending order: {prev} then {cur}")
    return problems
