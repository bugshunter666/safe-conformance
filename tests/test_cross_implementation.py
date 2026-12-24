"""Known-answer tests for the EIP-712 preimage, built from the Safe.sol assembly.

Safe computes, in assembly:

    structHash = keccak256(SAFE_TX_TYPEHASH, to, value, keccak256(data),
                           operation, safeTxGas, baseGas, gasPrice,
                           gasToken, refundReceiver, nonce)   // 352 bytes
    txHash     = keccak256(0x1901, domainSeparator, structHash) // 66 bytes
    domainSep  = keccak256(DOMAIN_SEPARATOR_TYPEHASH, chainId, safe)

These tests pin the exact byte layout, so a refactor that changes field order,
padding or the data hash is caught here rather than by a failed signature on
mainnet.
"""

import unittest

from safetx.hash import (
    DOMAIN_SEPARATOR_TYPEHASH,
    SAFE_TX_TYPEHASH,
    SafeTx,
    domain_separator,
    keccak256,
)

SAFE = "0x1111111111111111111111111111111111111111"
ZERO = "0x0000000000000000000000000000000000000000"


def word(v: int) -> bytes:
    return v.to_bytes(32, "big")


def addr(a: str) -> bytes:
    return bytes.fromhex(a[2:]).rjust(32, b"\x00")


class PreimageTests(unittest.TestCase):
    def test_struct_hash_matches_hand_built_preimage(self):
        tx = SafeTx(to=SAFE, value=5, data=b"\x01\x02", operation=1, safe_tx_gas=7,
                    base_gas=8, gas_price=9, nonce=11)
        expected = keccak256(
            SAFE_TX_TYPEHASH
            + addr(SAFE)
            + word(5)
            + keccak256(b"\x01\x02")
            + word(1)   # operation
            + word(7)   # safeTxGas
            + word(8)   # baseGas
            + word(9)   # gasPrice
            + addr(ZERO)
            + addr(ZERO)
            + word(11)
        )
        self.assertEqual(tx.struct_hash(), expected)

    def test_final_hash_matches_hand_built_preimage(self):
        tx = SafeTx(to=SAFE, nonce=1)
        expected = keccak256(b"\x19\x01" + domain_separator(1, SAFE) + tx.struct_hash())
        self.assertEqual(tx.eip712_hash(1, SAFE), expected)

    def test_domain_separator_matches_hand_built_preimage(self):
        expected = keccak256(DOMAIN_SEPARATOR_TYPEHASH + word(137) + addr(SAFE))
        self.assertEqual(domain_separator(137, SAFE), expected)

    def test_empty_data_uses_keccak_of_empty_not_zero_word(self):
        tx = SafeTx(to=SAFE)
        empty = keccak256(b"")
        hand = keccak256(
            SAFE_TX_TYPEHASH + addr(SAFE) + word(0) + empty
            + word(0) * 4 + addr(ZERO) + addr(ZERO) + word(0)
        )
        self.assertEqual(tx.struct_hash(), hand)
        self.assertNotEqual(empty, keccak256(b"\x00"))

if __name__ == "__main__":
    unittest.main()
