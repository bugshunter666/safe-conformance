"""Safe (safe-global/safe-smart-account) transaction hashing.

Implements the exact EIP-712 layout used by Safe.execTransaction, so that an
integrator can compute the hash a Safe will verify *before* asking owners to
sign, and compare it with whatever their SDK produced.

Constants are the on-chain ones (Safe.sol):
  SAFE_TX_TYPEHASH       0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8
  DOMAIN_SEPARATOR_TYPEHASH 0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from Crypto.Hash import keccak

SAFE_TX_TYPE = (
    "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,"
    "uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
)
DOMAIN_TYPE = "EIP712Domain(uint256 chainId,address verifyingContract)"

# Frozen on-chain constants. Tests recompute them from the type strings above.
SAFE_TX_TYPEHASH = bytes.fromhex(
    "bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8"
)
DOMAIN_SEPARATOR_TYPEHASH = bytes.fromhex(
    "47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218"
)

CALL = 0
DELEGATECALL = 1


def keccak256(data: bytes) -> bytes:
    k = keccak.new(digest_bits=256)
    k.update(data)
    return k.digest()


def _word(value: int) -> bytes:
    if value < 0 or value >= 1 << 256:
        raise ValueError(f"value out of uint256 range: {value}")
    return value.to_bytes(32, "big")


def _address(value: str) -> bytes:
    v = value.lower().removeprefix("0x")
    if len(v) != 40:
        raise ValueError(f"not an address: {value!r}")
    return bytes.fromhex(v).rjust(32, b"\x00")


def _bytes(value: bytes) -> bytes:
    return _word(len(value)) + value


@dataclass(frozen=True)
class SafeTx:
    to: str
    value: int = 0
    data: bytes = b""
    operation: int = CALL
    safe_tx_gas: int = 0
    base_gas: int = 0
    gas_price: int = 0
    gas_token: str = "0x0000000000000000000000000000000000000000"
    refund_receiver: str = "0x0000000000000000000000000000000000000000"
    nonce: int = 0

    def __post_init__(self) -> None:
        if self.operation not in (CALL, DELEGATECALL):
            raise ValueError("operation must be 0 (CALL) or 1 (DELEGATECALL)")
        for name in ("value", "safe_tx_gas", "base_gas", "gas_price", "nonce"):
            v = getattr(self, name)
            if not isinstance(v, int) or v < 0 or v >= 1 << 256:
                raise ValueError(f"{name} must be a uint256, got {v!r}")
        for name in ("to", "gas_token", "refund_receiver"):
            raw = getattr(self, name).lower().removeprefix("0x")
            if len(raw) != 40:
                raise ValueError(f"{name} is not an address: {getattr(self, name)!r}")
            try:
                bytes.fromhex(raw)
            except ValueError as exc:
                raise ValueError(f"{name} is not hex: {getattr(self, name)!r}") from exc

    def struct_hash(self) -> bytes:
        return keccak256(
            SAFE_TX_TYPEHASH
            + _address(self.to)
            + _word(self.value)
            + keccak256(self.data)  # abi.encode of `bytes` is (offset, length, data)
            + _word(self.operation)
            + _word(self.safe_tx_gas)
            + _word(self.base_gas)
            + _word(self.gas_price)
            + _address(self.gas_token)
            + _address(self.refund_receiver)
            + _word(self.nonce)
        )

    def eip712_hash(self, chain_id: int, safe_address: str) -> bytes:
        return keccak256(
            b"\x19\x01" + domain_separator(chain_id, safe_address) + self.struct_hash()
        )


def domain_separator(chain_id: int, safe_address: str) -> bytes:
    return keccak256(
        DOMAIN_SEPARATOR_TYPEHASH + _word(chain_id) + _address(safe_address)
    )


def safe_tx_hash(tx: SafeTx, chain_id: int, safe_address: str) -> str:
    return "0x" + tx.eip712_hash(chain_id, safe_address).hex()
