import unittest
from typing import cast
import payjoin
from .utils import (
    InMemoryReceiverPersister,
    InMemoryReceiverPersisterAsync,
    InMemorySenderPersister,
    InMemorySenderPersisterAsync,
)


class TestURIs(unittest.TestCase):
    def test_url_userinfo_rejection(self):
        uri = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https://example@evil.com?ciao"
        with self.assertRaisesRegex(payjoin.UriParseError, "UserinfoNotSupported"):
            payjoin.Uri.parse(uri)

    def test_url_encoded(self):
        uri = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https%3A%2F%2Fexample.com%3Fciao"
        self.assertTrue(payjoin.Uri.parse(uri), "pj url encoded is not valid")

    def test_valid_url(self):
        uri = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https://example.com?ciao"
        self.assertTrue(payjoin.Uri.parse(uri), "pj is not a valid uri")

    def test_missing_amount(self):
        uri = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pj=https://testnet.demo.btcpayserver.org/BTC/pj"
        self.assertTrue(payjoin.Uri.parse(uri), "missing amount should be ok")

    def test_valid_uris(self):
        https = str(payjoin.example_url())
        onion = "http://vjdpwgybvubne5hda6v4c5iaeeevhge6jvo3w2cl6eocbwwvwxp7b7qd.onion"

        base58 = "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX"
        bech32_upper = "BITCOIN:TB1Q6D3A2W975YNY0ASUVD9A67NER4NKS58FF0Q8G4"
        bech32_lower = "bitcoin:tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4"

        for address in [base58, bech32_upper, bech32_lower]:
            for pj in [https, onion]:
                uri = f"{address}?amount=1&pj={pj}"
                try:
                    payjoin.Uri.parse(uri)
                except Exception as e:
                    self.fail(f"Failed to create a valid Uri for {uri}. Error: {e}")


class TestReceiverPersistence(unittest.TestCase):
    def test_receiver_persistence(self):
        persister = InMemoryReceiverPersister()
        payjoin.ReceiverBuilder(
            "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
            "https://example.com",
            payjoin.OhttpKeys.decode(
                bytes.fromhex(
                    "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                )
            ),
        ).build().save(persister)
        result = payjoin.replay_receiver_event_log(persister)
        self.assertTrue(result.state().is_INITIALIZED())


# A consensus-encoded transaction with one input and one output. It spends
# nothing a fresh session holds.
UNRELATED_TX = bytes.fromhex(
    "02000000010000000000000000000000000000000000000000000000000000000000000000"
    "0000000000ffffffff0100000000000000000000000000"
)


OHTTP_KEYS = bytes.fromhex(
    "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
)


class TestFeeRate(unittest.TestCase):
    def test_fractional_rates(self):
        ceil = payjoin.fee_rate_from_sat_per_vb_ceil
        floor = payjoin.fee_rate_from_sat_per_vb_floor
        self.assertEqual(ceil(0.1), payjoin.fee_rate_from_sat_per_kwu(25))
        self.assertEqual(floor(0.1), payjoin.fee_rate_from_sat_per_kwu(25))
        self.assertEqual(ceil(0.101), payjoin.fee_rate_from_sat_per_kwu(26))
        self.assertEqual(floor(0.101), payjoin.fee_rate_from_sat_per_kwu(25))
        with self.assertRaises(payjoin.FfiValidationError.FeeRateInvalid):
            ceil(-1.0)

    def test_session_fee_cap(self):
        builder = payjoin.ReceiverBuilder(
            "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
            "https://example.com",
            payjoin.OhttpKeys.decode(OHTTP_KEYS),
        )
        builder.with_max_fee_rate(payjoin.fee_rate_from_sat_per_vb_floor(0.0))
        with self.assertRaises(payjoin.FfiValidationError.FeeRateOutOfRange):
            builder.with_max_fee_rate(payjoin.FeeRate(sat_per_kwu=2**64 - 1))


class TestPostQuantum(unittest.TestCase):
    def receiver_builder(self) -> payjoin.ReceiverBuilder:
        return payjoin.ReceiverBuilder(
            "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
            "https://example.com",
            payjoin.OhttpKeys.decode(OHTTP_KEYS),
        )

    def test_retry_carries_the_error(self):
        pq_builder = self.receiver_builder().with_post_quantum()
        request = pq_builder.create_key_request("https://example.com")
        step = pq_builder.process_key_response(bytes(1), request.client_response)
        self.assertTrue(step.is_RETRY())
        self.assertTrue(step.inner.is_ohttp_decapsulation_failure())
        # The builder is still there to ask again.
        pq_builder.create_key_request("https://example.com")


class TestClassifyReceiverTx(unittest.TestCase):
    def test_classify_receiver_tx_without_fallback(self):
        # A session that has not received the original has nothing to compare
        # against, and bytes that are not a transaction are rejected whatever
        # the session's state.
        persister = InMemoryReceiverPersister()
        payjoin.ReceiverBuilder(
            "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
            "https://example.com",
            payjoin.OhttpKeys.decode(
                bytes.fromhex(
                    "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                )
            ),
        ).build().save(persister)
        state = payjoin.replay_receiver_event_log(persister).state()

        self.assertIsNone(payjoin.classify_receiver_tx(state, UNRELATED_TX))
        with self.assertRaises(payjoin.TransactionParseError):
            payjoin.classify_receiver_tx(state, b"\x00")


class TestSenderPersistence(unittest.TestCase):
    def test_sender_persistence(self):
        # Create a receiver to just get the pj uri
        persister = InMemoryReceiverPersister()
        receiver = (
            payjoin.ReceiverBuilder(
                "2MuyMrZHkbHbfjudmKUy45dU4P17pjG2szK",
                "https://example.com",
                payjoin.OhttpKeys.decode(
                    bytes.fromhex(
                        "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                    )
                ),
            )
            .build()
            .save(persister)
        )
        uri = receiver.pj_uri()

        persister = InMemorySenderPersister()
        psbt = payjoin.original_psbt()
        with_reply_key = (
            payjoin.SenderBuilder(psbt, uri)
            .build_recommended(payjoin.fee_rate_from_sat_per_kwu(1000))
            .save(persister)
        )


class TestReceiverAsyncPersistence(unittest.TestCase):
    def test_receiver_async_persistence(self):
        import asyncio

        async def run_test():
            persister = InMemoryReceiverPersisterAsync()
            await (
                payjoin.ReceiverBuilder(
                    "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
                    "https://example.com",
                    payjoin.OhttpKeys.decode(
                        bytes.fromhex(
                            "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                        )
                    ),
                )
                .build()
                .save_async(persister)
            )
            result = await payjoin.replay_receiver_event_log_async(persister)
            self.assertTrue(result.state().is_INITIALIZED())

        asyncio.run(run_test())


class TestSenderAsyncPersistence(unittest.TestCase):
    def test_sender_async_persistence(self):
        import asyncio

        async def run_test():
            # Create a receiver to just get the pj uri
            persister = InMemoryReceiverPersisterAsync()
            receiver = await (
                payjoin.ReceiverBuilder(
                    "2MuyMrZHkbHbfjudmKUy45dU4P17pjG2szK",
                    "https://example.com",
                    payjoin.OhttpKeys.decode(
                        bytes.fromhex(
                            "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                        )
                    ),
                )
                .build()
                .save_async(persister)
            )
            uri = receiver.pj_uri()

            persister = InMemorySenderPersisterAsync()
            psbt = payjoin.original_psbt()
            with_reply_key = await (
                payjoin.SenderBuilder(psbt, uri)
                .build_recommended(payjoin.fee_rate_from_sat_per_kwu(1000))
                .save_async(persister)
            )

        asyncio.run(run_test())


class TestReceiverCancel(unittest.TestCase):
    def test_receiver_cancel(self):
        persister = InMemoryReceiverPersister()
        initialized = (
            payjoin.ReceiverBuilder(
                "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
                "https://example.com",
                payjoin.OhttpKeys.decode(
                    bytes.fromhex(
                        "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                    )
                ),
            )
            .build()
            .save(persister)
        )
        cancel_transition = initialized.cancel()
        fallback_tx = cancel_transition.save(persister)
        self.assertIsNone(fallback_tx)
        result = payjoin.replay_receiver_event_log(persister)
        self.assertTrue(result.state().is_CLOSED())


class TestReceiverCancelAsync(unittest.TestCase):
    def test_receiver_cancel_async(self):
        import asyncio

        async def run_test():
            persister = InMemoryReceiverPersisterAsync()
            initialized = await (
                payjoin.ReceiverBuilder(
                    "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
                    "https://example.com",
                    payjoin.OhttpKeys.decode(
                        bytes.fromhex(
                            "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                        )
                    ),
                )
                .build()
                .save_async(persister)
            )
            cancel_transition = initialized.cancel()
            fallback_tx = await cancel_transition.save_async(persister)
            self.assertIsNone(fallback_tx)
            result = await payjoin.replay_receiver_event_log_async(persister)
            self.assertTrue(result.state().is_CLOSED())

        asyncio.run(run_test())


class TestSenderCancel(unittest.TestCase):
    def test_sender_cancel(self):
        # Create a receiver to just get the pj uri
        persister = InMemoryReceiverPersister()
        receiver = (
            payjoin.ReceiverBuilder(
                "2MuyMrZHkbHbfjudmKUy45dU4P17pjG2szK",
                "https://example.com",
                payjoin.OhttpKeys.decode(
                    bytes.fromhex(
                        "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                    )
                ),
            )
            .build()
            .save(persister)
        )
        uri = receiver.pj_uri()

        persister = InMemorySenderPersister()
        psbt = payjoin.original_psbt()
        with_reply_key = (
            payjoin.SenderBuilder(psbt, uri)
            .build_recommended(payjoin.fee_rate_from_sat_per_kwu(1000))
            .save(persister)
        )
        cancel_transition = with_reply_key.cancel()
        pending_fallback = cancel_transition.save(persister)
        self.assertIsNotNone(pending_fallback)
        self.assertTrue(len(pending_fallback.fallback_tx()) > 0)
        result = payjoin.replay_sender_event_log(persister)
        self.assertTrue(result.state().is_SENDER_PENDING_FALLBACK())
        pending_fallback.close().save(persister)
        result = payjoin.replay_sender_event_log(persister)
        self.assertTrue(result.state().is_CLOSED())


class TestSenderCancelAsync(unittest.TestCase):
    def test_sender_cancel_async(self):
        import asyncio

        async def run_test():
            # Create a receiver to just get the pj uri
            persister = InMemoryReceiverPersisterAsync()
            receiver = await (
                payjoin.ReceiverBuilder(
                    "2MuyMrZHkbHbfjudmKUy45dU4P17pjG2szK",
                    "https://example.com",
                    payjoin.OhttpKeys.decode(
                        bytes.fromhex(
                            "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                        )
                    ),
                )
                .build()
                .save_async(persister)
            )
            uri = receiver.pj_uri()

            persister = InMemorySenderPersisterAsync()
            psbt = payjoin.original_psbt()
            with_reply_key = await (
                payjoin.SenderBuilder(psbt, uri)
                .build_recommended(payjoin.fee_rate_from_sat_per_kwu(1000))
                .save_async(persister)
            )
            cancel_transition = with_reply_key.cancel()
            pending_fallback = await cancel_transition.save_async(persister)
            self.assertIsNotNone(pending_fallback)
            self.assertTrue(len(pending_fallback.fallback_tx()) > 0)
            result = await payjoin.replay_sender_event_log_async(persister)
            self.assertTrue(result.state().is_SENDER_PENDING_FALLBACK())
            await pending_fallback.close().save_async(persister)
            result = await payjoin.replay_sender_event_log_async(persister)
            self.assertTrue(result.state().is_CLOSED())

        asyncio.run(run_test())


class TestValidation(unittest.TestCase):
    def test_receiver_builder_rejects_bad_address(self):
        with self.assertRaises(cast(type[Exception], payjoin.BuildReceiverError)):
            payjoin.ReceiverBuilder(
                "not-an-address",
                "https://example.com",
                payjoin.OhttpKeys.decode(
                    bytes.fromhex(
                        "01001604ba48c49c3d4a92a3ad00ecc63a024da10ced02180c73ec12d8a7ad2cc91bb483824fe2bee8d28bfe2eb2fc6453bc4d31cd851e8a6540e86c5382af588d370957000400010003"
                    )
                ),
            )

    def test_input_pair_rejects_invalid_outpoint(self):
        with self.assertRaises(cast(type[Exception], payjoin.InputPairError)):
            txin = payjoin.TxIn(
                previous_output=payjoin.OutPoint(txid="deadbeef", vout=0),
                script_sig=bytes(),
                sequence=0,
                witness=[],
            )
            psbtin = payjoin.PsbtInput(
                witness_utxo=None, redeem_script=None, witness_script=None
            )
            payjoin.InputPair(txin, psbtin, None)

    def test_sender_builder_rejects_bad_psbt(self):
        uri = payjoin.Uri.parse(
            "bitcoin:tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4?pj=https://example.com/pj"
        ).check_pj_supported()
        with self.assertRaises(cast(type[Exception], payjoin.SenderInputError)):
            payjoin.SenderBuilder("not-a-psbt", uri)


if __name__ == "__main__":
    unittest.main()
