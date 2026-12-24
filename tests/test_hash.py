import unittest

from safetx.hash import (
    DOMAIN_SEPARATOR_TYPEHASH,
    DOMAIN_TYPE,
    SAFE_TX_TYPE,
    SAFE_TX_TYPEHASH,
    SafeTx,
    domain_separator,
    keccak256,
    safe_tx_hash,
)

SAFE = "0x1111111111111111111111111111111111111111"
CHAIN = 1


class TypeHashTests(unittest.TestCase):
    def test_safe_tx_typehash_matches_onchain_constant(self):
        self.assertEqual(keccak256(SAFE_TX_TYPE.encode()), SAFE_TX_TYPEHASH)

    def test_domain_typehash_matches_onchain_constant(self):
        self.assertEqual(keccak256(DOMAIN_TYPE.encode()), DOMAIN_SEPARATOR_TYPEHASH)


class HashingTests(unittest.TestCase):
    def setUp(self):
        self.tx = SafeTx(to=SAFE, value=10**18, data=b"\xde\xad\xbe\xef", nonce=7)

    def test_domain_separator_is_chain_bound(self):
        self.assertNotEqual(
            domain_separator(1, SAFE), domain_separator(10, SAFE)
        )

    def test_domain_separator_is_safe_bound(self):
        other = "0x2222222222222222222222222222222222222222"
        self.assertNotEqual(domain_separator(CHAIN, SAFE), domain_separator(CHAIN, other))

    def test_hash_changes_with_every_field(self):
        base = safe_tx_hash(self.tx, CHAIN, SAFE)
        variants = [
            SafeTx(to=SAFE, value=10**18 + 1, data=b"\xde\xad\xbe\xef", nonce=7),
            SafeTx(to=SAFE, value=10**18, data=b"\xde\xad\xbe", nonce=7),
            SafeTx(to=SAFE, value=10**18, data=b"\xde\xad\xbe\xef", nonce=8),
            SafeTx(to=SAFE, value=10**18, data=b"\xde\xad\xbe\xef", nonce=7, safe_tx_gas=1),
            SafeTx(to=SAFE, value=10**18, data=b"\xde\xad\xbe\xef", nonce=7, base_gas=1),
            SafeTx(to=SAFE, value=10**18, data=b"\xde\xad\xbe\xef", nonce=7, gas_price=1),
            SafeTx(to=SAFE, value=10**18, data=b"\xde\xad\xbe\xef", nonce=7,
                   refund_receiver="0x3333333333333333333333333333333333333333"),
        ]
        for variant in variants:
            self.assertNotEqual(base, safe_tx_hash(variant, CHAIN, SAFE))

    def test_hash_is_stable_and_hex(self):
        h = safe_tx_hash(self.tx, CHAIN, SAFE)
        self.assertTrue(h.startswith("0x"))
        self.assertEqual(len(h), 66)
        self.assertEqual(h, safe_tx_hash(self.tx, CHAIN, SAFE))

    def test_operation_must_be_call_or_delegatecall(self):
        with self.assertRaises(ValueError):
            SafeTx(to=SAFE, operation=2)

    def test_value_must_fit_uint256(self):
        with self.assertRaises(ValueError):
            SafeTx(to=SAFE, value=1 << 256)

    def test_bad_address_rejected(self):
        with self.assertRaises(ValueError):
            SafeTx(to="0x1234")


if __name__ == "__main__":
    unittest.main()
