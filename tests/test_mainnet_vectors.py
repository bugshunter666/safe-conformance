"""Real mainnet transactions, hashed by us and compared with the Safe service.

The fixture is three executed transactions of a live Safe
(0x849D52316331967b6fF1198e5E32A0eB168D039d, Ethereum mainnet), captured from the
public Safe Transaction Service on 2026-12-24. The `safeTxHash` recorded by the
service is the hash that the Safe contract verified when owners signed, so it is
an external check on our byte layout, not a self-consistency check.
"""

import json
import os
import unittest

from safetx.hash import SafeTx, safe_tx_hash

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "mainnet_txs.json")


class MainnetVectorTests(unittest.TestCase):
    def setUp(self):
        with open(FIXTURE, "r", encoding="utf-8") as fh:
            self.fixture = json.load(fh)

    def _tx(self, record):
        data = record["data"] or "0x"
        return SafeTx(
            to=record["to"],
            value=int(record["value"]),
            data=bytes.fromhex(data[2:]),
            operation=int(record["operation"]),
            safe_tx_gas=int(record["safeTxGas"]),
            base_gas=int(record["baseGas"]),
            gas_price=int(record["gasPrice"]),
            gas_token=record["gasToken"],
            refund_receiver=record["refundReceiver"],
            nonce=int(record["nonce"]),
        )

    def test_fixture_is_not_empty(self):
        self.assertGreaterEqual(len(self.fixture["transactions"]), 3)

    def test_matches_service_hash_for_every_fixture(self):
        for record in self.fixture["transactions"]:
            with self.subTest(nonce=record["nonce"]):
                self.assertEqual(
                    safe_tx_hash(
                        self._tx(record), self.fixture["chainId"], self.fixture["safe"]
                    ),
                    record["safeTxHash"],
                )

    def test_delegatecall_fixture_present(self):
        """The fixtures include DELEGATECALL (operation 1) so the flag is exercised."""
        self.assertTrue(any(int(r["operation"]) == 1 for r in self.fixture["transactions"]))


if __name__ == "__main__":
    unittest.main()
