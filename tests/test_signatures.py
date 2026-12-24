import unittest

from safetx.signatures import (
    APPROVED_HASH,
    CONTRACT,
    ECDSA,
    ETH_SIGN,
    RECORD,
    SignatureError,
    check_ordering,
    parse,
)

OWNER_A = bytes.fromhex("11" * 20)
OWNER_B = bytes.fromhex("22" * 20)


def ecdsa_record(owner_byte: int, v: int = 27) -> bytes:
    return bytes([owner_byte]) * 32 + bytes([owner_byte]) * 32 + bytes([v])


def approved_record(owner: bytes) -> bytes:
    return owner.rjust(32, b"\x00") + b"\x00" * 32 + b"\x01"


class ParseTests(unittest.TestCase):
    def test_ecdsa_and_eth_sign_types(self):
        blob = ecdsa_record(0x11, 27) + ecdsa_record(0x22, 32)
        sigs = parse(blob)
        self.assertEqual([s.kind for s in sigs], [ECDSA, ETH_SIGN])
        self.assertEqual(sigs[1].problems, [])

    def test_approved_hash_owner_extracted(self):
        sigs = parse(approved_record(OWNER_A))
        self.assertEqual(sigs[0].kind, APPROVED_HASH)
        self.assertEqual(sigs[0].owner, "0x" + "11" * 20)
        self.assertEqual(sigs[0].problems, [])

    def test_approved_hash_with_nonzero_s_is_flagged(self):
        blob = OWNER_A.rjust(32, b"\x00") + b"\xff" * 32 + b"\x01"
        sigs = parse(blob)
        self.assertTrue(any("non-zero s" in p for p in sigs[0].problems))

    def test_contract_signature_offset_and_data(self):
        data = b"\xaa" * 65
        # first record points at offset 65; the blob after it holds length + data
        head = (65).to_bytes(32, "big") + b"\x00" * 32 + b"\x00"
        tail = len(data).to_bytes(32, "big") + data
        sigs = parse(head + tail)
        self.assertEqual(sigs[0].kind, CONTRACT)
        self.assertEqual(sigs[0].offset, 65)
        self.assertEqual(sigs[0].data, data)
        self.assertEqual(sigs[0].problems, [])

    def test_contract_signature_offset_out_of_range(self):
        blob = (9999).to_bytes(32, "big") + b"\x00" * 32 + b"\x00"
        sigs = parse(blob)
        self.assertTrue(any("outside the blob" in p for p in sigs[0].problems))

    def test_contract_signature_length_runs_past_end(self):
        head = (65).to_bytes(32, "big") + b"\x00" * 32 + b"\x00"
        tail = (500).to_bytes(32, "big") + b"\xaa" * 10
        sigs = parse(head + tail)
        self.assertTrue(any("runs past the end" in p for p in sigs[0].problems))

    def test_short_blob_rejected(self):
        with self.assertRaises(SignatureError):
            parse(b"\x00" * (RECORD - 1))

    def test_invalid_v_flagged(self):
        sigs = parse(ecdsa_record(0x11, 5))
        self.assertTrue(any("not a valid Safe signature type" in p for p in sigs[0].problems))


class OrderingTests(unittest.TestCase):
    def test_ascending_owners_pass(self):
        self.assertEqual(check_ordering(parse(approved_record(OWNER_A) + approved_record(OWNER_B))), [])

    def test_descending_owners_flagged(self):
        problems = check_ordering(parse(approved_record(OWNER_B) + approved_record(OWNER_A)))
        self.assertEqual(len(problems), 1)


if __name__ == "__main__":
    unittest.main()
