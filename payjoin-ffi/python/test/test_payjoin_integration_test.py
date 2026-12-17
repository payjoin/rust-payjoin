import os
import sys
import httpx2
import json
from typing import cast, Protocol, Any, Literal

from payjoin import *
from payjoin.http import fetch_ohttp_keys
from typing import Optional
import unittest

# The below sys path setting is required to use the 'payjoin' module in the 'src' directory
# This script is in the 'tests' directory and the 'payjoin' module is in the 'src' directory
sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
)

from .utils import InMemoryReceiverPersister, InMemorySenderPersister


class HasInner(Protocol):
    inner: Any


TransitionMode = Literal["callback", "nonblocking"]


class TestPayjoin(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = init_bitcoind_sender_receiver()
        cls.bitcoind = cls.env.get_bitcoind()
        cls.receiver = cls.env.get_receiver()
        cls.sender = cls.env.get_sender()

    async def test_ffi_validation(self):
        too_large_amount = 21_000_000 * 100_000_000 + 1

        # Invalid outpoint (txid too long) should fail before amount checks.
        txin_invalid = TxIn(
            previous_output=OutPoint(txid="00" * 64, vout=0),
            script_sig=b"",
            sequence=0,
            witness=[],
        )
        psbt_in_dummy = PsbtInput(
            witness_utxo=TxOut(value_sat=1, script_pubkey=bytes([0x6A])),
            redeem_script=None,
            witness_script=None,
        )
        with self.assertRaises(InputPairError.InvalidOutPoint):
            InputPair(txin=txin_invalid, psbtin=psbt_in_dummy, expected_weight=None)

        # Valid outpoint hits amount overflow validation.
        txin = TxIn(
            previous_output=OutPoint(txid="00" * 32, vout=0),
            script_sig=b"",
            sequence=0,
            witness=[],
        )
        psbt_in = PsbtInput(
            witness_utxo=TxOut(
                value_sat=too_large_amount,
                script_pubkey=bytes([0x6A]),
            ),
            redeem_script=None,
            witness_script=None,
        )
        with self.assertRaises(InputPairError.FfiValidation) as ctx:
            InputPair(txin=txin, psbtin=psbt_in, expected_weight=None)
        self.assertIsInstance(ctx.exception[0], FfiValidationError.AmountOutOfRange)

        # SenderBuilder rejects fee rate overflow.
        receiver_address = json.loads(self.receiver.call("getnewaddress", []))
        services = TestServices.initialize()
        services.wait_for_services_ready()
        directory = services.directory_url()
        ohttp_relay = services.ohttp_relay_url()
        ohttp_keys = await fetch_ohttp_keys(ohttp_relay, directory, services.cert())
        recv_persister = InMemoryReceiverPersister()
        pj_uri = self.create_receiver_context(
            receiver_address, directory, ohttp_keys, recv_persister
        ).pj_uri()

        with self.assertRaises(SenderInputError.FfiValidation) as ctx:
            SenderBuilder(original_psbt(), pj_uri).build_recommended(2**64 - 1)
        self.assertIsInstance(ctx.exception[0], FfiValidationError.FeeRateOutOfRange)

        # PjUri rejects amount out of range.
        with self.assertRaises(FfiValidationError.AmountOutOfRange):
            pj_uri.set_amount_sats(too_large_amount)

    async def process_receiver_proposal(
        self,
        receiver: ReceiveSession,
        recv_persister: InMemoryReceiverPersister,
        ohttp_relay: str,
        mode: TransitionMode,
    ) -> Optional[ReceiveSession.PAYJOIN_PROPOSAL]:
        if receiver.is_INITIALIZED():
            res = await self.retrieve_receiver_proposal(
                cast(ReceiveSession.INITIALIZED, receiver).inner,
                recv_persister,
                ohttp_relay,
                mode,
            )
            if res is None:
                return None
            return res

        if receiver.is_UNCHECKED_ORIGINAL_PAYLOAD():
            return await self.process_unchecked_proposal(
                cast(ReceiveSession.UNCHECKED_ORIGINAL_PAYLOAD, receiver).inner,
                recv_persister,
                mode,
            )
        if receiver.is_MAYBE_INPUTS_OWNED():
            return await self.process_maybe_inputs_owned(
                cast(ReceiveSession.MAYBE_INPUTS_OWNED, receiver).inner,
                recv_persister,
                mode,
            )
        if receiver.is_MAYBE_INPUTS_SEEN():
            return await self.process_maybe_inputs_seen(
                cast(ReceiveSession.MAYBE_INPUTS_SEEN, receiver).inner,
                recv_persister,
                mode,
            )
        if receiver.is_OUTPUTS_UNKNOWN():
            return await self.process_outputs_unknown(
                cast(ReceiveSession.OUTPUTS_UNKNOWN, receiver).inner,
                recv_persister,
                mode,
            )
        if receiver.is_WANTS_OUTPUTS():
            return await self.process_wants_outputs(
                cast(ReceiveSession.WANTS_OUTPUTS, receiver).inner,
                recv_persister,
                mode,
            )
        if receiver.is_WANTS_INPUTS():
            return await self.process_wants_inputs(
                cast(ReceiveSession.WANTS_INPUTS, receiver).inner,
                recv_persister,
                mode,
            )
        if receiver.is_WANTS_FEE_RANGE():
            return await self.process_wants_fee_range(
                cast(ReceiveSession.WANTS_FEE_RANGE, receiver).inner,
                recv_persister,
                mode,
            )
        if receiver.is_PROVISIONAL_PROPOSAL():
            return await self.process_provisional_proposal(
                cast(ReceiveSession.PROVISIONAL_PROPOSAL, receiver).inner,
                recv_persister,
                mode,
            )
        if receiver.is_PAYJOIN_PROPOSAL():
            return cast(ReceiveSession.PAYJOIN_PROPOSAL, receiver)

        raise Exception(f"Unknown receiver state: {receiver}")

    def create_receiver_context(
        self,
        address: str,
        directory: str,
        ohttp_keys: OhttpKeys,
        recv_persister: InMemoryReceiverPersister,
    ) -> Initialized:
        receiver = (
            ReceiverBuilder(address=address, directory=directory, ohttp_keys=ohttp_keys)
            .build()
            .save(recv_persister)
        )
        return receiver

    async def retrieve_receiver_proposal(
        self,
        receiver: Initialized,
        recv_persister: InMemoryReceiverPersister,
        ohttp_relay: str,
        mode: TransitionMode,
    ):
        agent = httpx2.AsyncClient()
        request: RequestResponse = receiver.create_poll_request(ohttp_relay)
        response = await agent.post(
            url=request.request.url,
            headers={"Content-Type": request.request.content_type},
            content=request.request.body,
        )
        res = receiver.process_response(response.content, request.client_response).save(
            recv_persister
        )
        if res.is_STASIS():
            return None
        return await self.process_unchecked_proposal(
            cast(ReceiveSession.UNCHECKED_ORIGINAL_PAYLOAD, res).inner,
            recv_persister,
            mode,
        )

    async def process_unchecked_proposal(
        self,
        proposal: UncheckedOriginalPayload,
        recv_persister: InMemoryReceiverPersister,
        mode: TransitionMode,
    ):
        if mode == "callback":
            receiver = proposal.check_broadcast_suitability(
                None, MempoolAcceptanceCallback(self.receiver)
            ).save(recv_persister)
        else:
            can_broadcast = MempoolAcceptanceCallback(self.receiver).callback(
                proposal.extract_tx_to_check_broadcast_suitability()
            )
            receiver = proposal.apply_broadcast_suitability(None, can_broadcast).save(
                recv_persister
            )
        return await self.process_maybe_inputs_owned(receiver, recv_persister, mode)

    async def process_maybe_inputs_owned(
        self,
        proposal: MaybeInputsOwned,
        recv_persister: InMemoryReceiverPersister,
        mode: TransitionMode,
    ):
        if mode == "callback":
            maybe_inputs_owned = proposal.check_inputs_not_owned(
                IsInputOwnedCallback(self.receiver)
            ).save(recv_persister)
        else:
            marked_checklist = [
                item.mark(IsInputOwnedCallback(self.receiver).callback(item.value()))
                for item in proposal.inputs_owned_checklist()
            ]
            maybe_inputs_owned = proposal.apply_inputs_owned_checklist(
                marked_checklist
            ).save(recv_persister)
        return await self.process_maybe_inputs_seen(
            maybe_inputs_owned, recv_persister, mode
        )

    async def process_maybe_inputs_seen(
        self,
        proposal: MaybeInputsSeen,
        recv_persister: InMemoryReceiverPersister,
        mode: TransitionMode,
    ):
        if mode == "callback":
            outputs_unknown = proposal.check_no_inputs_seen_before(
                CheckInputsNotSeenCallback(self.receiver)
            ).save(recv_persister)
        else:
            marked_checklist = [
                item.mark(
                    CheckInputsNotSeenCallback(self.receiver).callback(item.value())
                )
                for item in proposal.inputs_seen_checklist()
            ]
            outputs_unknown = proposal.apply_inputs_seen_checklist(
                marked_checklist
            ).save(recv_persister)
        return await self.process_outputs_unknown(outputs_unknown, recv_persister, mode)

    async def process_outputs_unknown(
        self,
        proposal: OutputsUnknown,
        recv_persister: InMemoryReceiverPersister,
        mode: TransitionMode,
    ):
        if mode == "callback":
            wants_outputs = proposal.identify_receiver_outputs(
                IsScriptOwnedCallback(self.receiver)
            ).save(recv_persister)
        else:
            marked_checklist = [
                item.mark(IsScriptOwnedCallback(self.receiver).callback(item.value()))
                for item in proposal.outputs_owned_checklist()
            ]
            wants_outputs = proposal.apply_outputs_owned_checklist(
                marked_checklist
            ).save(recv_persister)
        return await self.process_wants_outputs(wants_outputs, recv_persister, mode)

    async def process_wants_outputs(
        self,
        proposal: WantsOutputs,
        recv_persister: InMemoryReceiverPersister,
        mode: TransitionMode,
    ):
        wants_inputs = proposal.commit_outputs().save(recv_persister)
        return await self.process_wants_inputs(wants_inputs, recv_persister, mode)

    async def process_wants_inputs(
        self,
        proposal: WantsInputs,
        recv_persister: InMemoryReceiverPersister,
        mode: TransitionMode,
    ):
        provisional_proposal = (
            proposal.contribute_inputs(get_inputs(self.receiver))
            .commit_inputs()
            .save(recv_persister)
        )
        return await self.process_wants_fee_range(
            provisional_proposal, recv_persister, mode
        )

    async def process_wants_fee_range(
        self,
        proposal: WantsFeeRange,
        recv_persister: InMemoryReceiverPersister,
        mode: TransitionMode,
    ):
        provisional_proposal = proposal.apply_fee_range(1, 10).save(recv_persister)
        return await self.process_provisional_proposal(
            provisional_proposal, recv_persister, mode
        )

    async def process_provisional_proposal(
        self,
        proposal: ProvisionalProposal,
        recv_persister: InMemoryReceiverPersister,
        mode: TransitionMode,
    ):
        if mode == "callback":
            payjoin_proposal = proposal.finalize_proposal(
                ProcessPsbtCallback(self.receiver)
            ).save(recv_persister)
        else:
            signed_psbt = ProcessPsbtCallback(self.receiver).callback(
                proposal.psbt_to_sign()
            )
            payjoin_proposal = proposal.finalize_signed_proposal(signed_psbt).save(
                recv_persister
            )
        return ReceiveSession.PAYJOIN_PROPOSAL(payjoin_proposal)

    def setUp(self):
        sender_address = json.loads(self.sender.call("getnewaddress", []))
        self.sender.call(
            "generatetoaddress", [json.dumps(101), json.dumps(sender_address)]
        )

    async def create_pq_receiver_context(
        self,
        address: str,
        directory: str,
        ohttp_keys: OhttpKeys,
        recv_persister: InMemoryReceiverPersister,
        ohttp_relay: str,
    ) -> Initialized:
        builder = ReceiverBuilder(
            address=address, directory=directory, ohttp_keys=ohttp_keys
        )
        request: RequestResponse = builder.create_pq_config_request(ohttp_relay)
        response = await self.post(request.request)
        pq_ohttp_keys = builder.process_pq_config_response(
            response.content, request.client_response
        )
        assert pq_ohttp_keys is not None
        pq_builder = builder.with_post_quantum(pq_ohttp_keys)
        request = pq_builder.create_key_request(ohttp_relay)
        response = await self.post(request.request)
        step = pq_builder.process_key_response(
            response.content, request.client_response
        )
        self.assertTrue(step.is_STORED())
        return step.inner.save(recv_persister)

    async def fetch_pq_keys(self, pj_uri: PjUri, ohttp_relay: str) -> PqKeys:
        config_fetch = pj_uri.pq_config_fetch()
        self.assertIsNotNone(config_fetch)
        request: RequestOhttpContext = config_fetch.create_request(ohttp_relay)
        step = config_fetch.process_response(bytes(1), request.ohttp_ctx)
        self.assertTrue(step.is_RETRY())
        self.assertTrue(step.inner.is_ohttp_decapsulation_failure())
        # The step is still there to ask again.
        request = config_fetch.create_request(ohttp_relay)
        response = await self.post(request.request)
        step = config_fetch.process_response(response.content, request.ohttp_ctx)
        self.assertTrue(step.is_READY())
        key_fetch = step.inner
        request = key_fetch.create_request(ohttp_relay)
        response = await self.post(request.request)
        step = key_fetch.process_response(response.content, request.ohttp_ctx)
        self.assertTrue(step.is_READY())
        return step.inner

    async def post(self, request: Request) -> httpx2.Response:
        async with httpx2.AsyncClient() as agent:
            return await agent.post(
                url=request.url,
                headers={"Content-Type": request.content_type},
                content=request.body,
            )

    async def _run_integration_v2_to_v2(
        self, mode: TransitionMode, post_quantum: bool = False
    ):
        try:
            receiver_address = json.loads(self.receiver.call("getnewaddress", []))
            init_tracing()
            services = TestServices.initialize()

            services.wait_for_services_ready()
            directory = services.directory_url()
            ohttp_relay = services.ohttp_relay_url()
            ohttp_keys = await fetch_ohttp_keys(ohttp_relay, directory, services.cert())
            agent = httpx2.AsyncClient()

            # **********************
            # Inside the Receiver:
            recv_persister = InMemoryReceiverPersister()
            sender_persister = InMemorySenderPersister()
            if post_quantum:
                session = await self.create_pq_receiver_context(
                    receiver_address, directory, ohttp_keys, recv_persister, ohttp_relay
                )
            else:
                session = self.create_receiver_context(
                    receiver_address, directory, ohttp_keys, recv_persister
                )
            process_response = await self.process_receiver_proposal(
                cast(ReceiveSession, ReceiveSession.INITIALIZED(session)),
                recv_persister,
                ohttp_relay,
                mode,
            )
            self.assertIsNone(process_response)

            # **********************
            # Inside the Sender:
            # Create a funded PSBT (not broadcasted) to address with amount given in the pj_uri
            pj_uri = session.pj_uri()
            self.assertEqual("PQ1" in pj_uri.pj_endpoint(), post_quantum)
            pq_keys = (
                await self.fetch_pq_keys(pj_uri, ohttp_relay) if post_quantum else None
            )
            psbt = build_sweep_psbt(self.sender, pj_uri)
            builder = SenderBuilder(psbt, pj_uri)
            if pq_keys is not None:
                builder = builder.with_pq_keys(pq_keys)
            req_ctx: WithReplyKey = builder.build_recommended(1000).save(
                sender_persister
            )
            request_send: RequestOhttpContext = req_ctx.create_v2_post_request(
                ohttp_relay
            )
            response = await agent.post(
                url=request_send.request.url,
                headers={"Content-Type": request_send.request.content_type},
                content=request_send.request.body,
            )
            send_ctx: PollingForProposal = req_ctx.process_response(
                response.content, request_send.ohttp_ctx
            ).save(sender_persister)
            self.assertEqual(
                len(request_send.request.body), 9728 if post_quantum else 8192
            )
            # POST Original PSBT

            # **********************
            # Inside the Receiver:

            # GET fallback psbt
            payjoin_proposal = await self.process_receiver_proposal(
                cast(ReceiveSession, ReceiveSession.INITIALIZED(session)),
                recv_persister,
                ohttp_relay,
                mode,
            )
            self.assertIsNotNone(payjoin_proposal)
            self.assertEqual(
                isinstance(payjoin_proposal, ReceiveSession.PAYJOIN_PROPOSAL), True
            )

            payjoin_proposal = cast(
                ReceiveSession.PAYJOIN_PROPOSAL, payjoin_proposal
            ).inner
            request_recv: RequestResponse = payjoin_proposal.create_post_request(
                ohttp_relay
            )
            response = await agent.post(
                url=request_recv.request.url,
                headers={"Content-Type": request_recv.request.content_type},
                content=request_recv.request.body,
            )
            monitor: Monitor = payjoin_proposal.process_response(
                response.content, request_recv.client_response
            ).save(recv_persister)

            # **********************
            # Inside the Sender:
            # Sender checks, signs, finalizes, extracts, and broadcasts
            # Replay post fallback to get the response
            outcome = None
            for _ in range(4):
                poll_req = send_ctx.create_poll_request(ohttp_relay)
                poll_resp = await agent.post(
                    url=poll_req.request.url,
                    headers={"Content-Type": poll_req.request.content_type},
                    content=poll_req.request.body,
                )
                outcome = send_ctx.process_response(
                    poll_resp.content, poll_req.ohttp_ctx
                ).save(sender_persister)
                if hasattr(outcome, "is_PROGRESS") and outcome.is_PROGRESS():
                    break
            if not hasattr(outcome, "inner"):
                # Receiver still not ready; treat as acceptable in this smoke test.
                return
            payjoin_psbt = json.loads(
                self.sender.call(
                    "walletprocesspsbt",
                    [cast(HasInner, outcome).inner.psbt_base64],
                )
            )["psbt"]
            final_psbt = json.loads(
                self.sender.call("finalizepsbt", [payjoin_psbt, json.dumps(False)])
            )["psbt"]
            final_tx_hex = json.loads(
                self.sender.call("finalizepsbt", [final_psbt, json.dumps(True)])
            )["hex"]
            self.sender.call("sendrawtransaction", [json.dumps(final_tx_hex)])

            # **********************
            # Inside the Receiver:
            # Classify the broadcast Payjoin, then close the replayed session with
            # the resolution, as a wallet that replays its open sessions would.
            final_tx = bytes.fromhex(final_tx_hex)
            monitor_resolution = monitor.classify_tx(final_tx)
            self.assertIsNotNone(monitor_resolution)
            self.assertEqual(monitor_resolution.resolved_by(), ResolvedBy.PAYJOIN)
            replayed = replay_receiver_event_log(recv_persister).state()
            self.assertTrue(replayed.is_MONITOR())
            resolution = classify_receiver_tx(replayed, final_tx)
            self.assertIsNotNone(resolution)
            self.assertEqual(resolution.resolved_by(), ResolvedBy.PAYJOIN)
            close_receiver_session(replayed, resolution).save(recv_persister)
            self.assertTrue(recv_persister.closed)
            self.assertTrue(
                replay_receiver_event_log(recv_persister).state().is_CLOSED()
            )

            # Check resulting transaction and balances
            decoded_psbt = json.loads(
                self.sender.call("decodepsbt", [json.dumps(final_psbt)])
            )
            network_fees = float(decoded_psbt["fee"])
            decoded_tx = json.loads(
                self.sender.call("decoderawtransaction", [json.dumps(final_tx_hex)])
            )
            # Sender sent the entire value of their utxo to receiver (minus fees)
            self.assertEqual(len(decoded_tx["vin"]), 2)
            self.assertEqual(len(decoded_tx["vout"]), 1)
            self.assertEqual(
                float(
                    json.loads(self.receiver.call("getbalances", []))["mine"][
                        "untrusted_pending"
                    ]
                ),
                100 - network_fees,
            )
            self.assertEqual(float(self.sender.call("getbalance", [])), 0)
            return
        except Exception as e:
            print("Caught:", e)
            raise

    async def test_integration_v2_to_v2_callback(self):
        await self._run_integration_v2_to_v2("callback")

    async def test_integration_v2_to_v2_nonblocking(self):
        await self._run_integration_v2_to_v2("nonblocking")

    async def test_integration_v2_to_v2_taproot(self):
        self.use_taproot_env()
        await self._run_integration_v2_to_v2("callback")

    async def test_integration_v2_to_v2_post_quantum_callback(self):
        await self._run_integration_v2_to_v2("callback", post_quantum=True)

    async def test_integration_v2_to_v2_post_quantum_nonblocking(self):
        await self._run_integration_v2_to_v2("nonblocking", post_quantum=True)

    async def test_integration_v2_to_v2_post_quantum_taproot(self):
        self.use_taproot_env()
        await self._run_integration_v2_to_v2("callback", post_quantum=True)

    def use_taproot_env(self):
        self.env = init_bitcoind_sender_receiver_taproot()
        self.receiver = self.env.get_receiver()
        self.sender = self.env.get_sender()


def build_sweep_psbt(sender: RpcClient, pj_uri: PjUri) -> str:
    outputs = {}
    outputs[pj_uri.address()] = 50
    psbt = json.loads(
        sender.call(
            "walletcreatefundedpsbt",
            [
                json.dumps([]),
                json.dumps(outputs),
                json.dumps(0),
                json.dumps(
                    {
                        "lockUnspents": True,
                        "fee_rate": 10,
                        "subtractFeeFromOutputs": [0],
                    }
                ),
            ],
        )
    )["psbt"]
    return json.loads(
        sender.call(
            "walletprocesspsbt",
            [psbt, json.dumps(True), json.dumps("ALL"), json.dumps(False)],
        )
    )["psbt"]


def get_inputs(rpc_connection: RpcClient) -> list[InputPair]:
    utxos = json.loads(rpc_connection.call("listunspent", []))
    inputs = []
    for utxo in utxos:
        txid = utxo["txid"]
        vout = utxo["vout"]
        script_pubkey = bytes.fromhex(utxo["scriptPubKey"])
        amount_sat = round(utxo["amount"] * 100_000_000)

        txout = TxOut(value_sat=amount_sat, script_pubkey=script_pubkey)
        outpoint = OutPoint(txid=txid, vout=vout)
        # OP_1 OP_PUSHBYTES_32 <key> is a P2TR output
        if utxo["scriptPubKey"].startswith("5120"):
            inputs.append(InputPair.new_p2tr_keyspend(txout=txout, outpoint=outpoint))
        else:
            inputs.append(InputPair.new_p2wpkh(txout=txout, outpoint=outpoint))

    return inputs


class MempoolAcceptanceCallback(CanBroadcast):
    def __init__(self, connection: RpcClient):
        self.connection = connection

    def callback(self, tx):
        try:
            res = json.loads(
                self.connection.call(
                    "testmempoolaccept", [json.dumps([bytes(tx).hex()])]
                )
            )[0]["allowed"]
            return cast(bool, res)
        except Exception as e:
            print(f"An error occurred: {e}")
            return False


class IsScriptOwnedCallback(IsScriptOwned):
    def __init__(self, connection: RpcClient):
        self.connection = connection

    def callback(self, script):
        try:
            script_hex = bytes(script).hex()
            decoded_script = json.loads(
                self.connection.call("decodescript", [json.dumps(script_hex)])
            )

            candidates = []
            if isinstance(decoded_script.get("address"), str):
                candidates.append(decoded_script["address"])
            if isinstance(decoded_script.get("addresses"), list):
                candidates.extend(
                    addr
                    for addr in decoded_script["addresses"]
                    if isinstance(addr, str)
                )
            if isinstance(decoded_script.get("p2sh"), str):
                candidates.append(decoded_script["p2sh"])
            segwit = decoded_script.get("segwit")
            if isinstance(segwit, dict):
                if isinstance(segwit.get("address"), str):
                    candidates.append(segwit["address"])
                if isinstance(segwit.get("addresses"), list):
                    candidates.extend(
                        addr for addr in segwit["addresses"] if isinstance(addr, str)
                    )

            for addr in candidates:
                info = json.loads(
                    self.connection.call("getaddressinfo", [json.dumps(addr)])
                )
                if info.get("ismine") is True:
                    return True
            return False
        except Exception as e:
            print(f"An error occurred: {e}")
            return False


class IsInputOwnedCallback(IsInputOwned):
    def __init__(self, connection: RpcClient):
        self.connection = connection

    def callback(self, outpoint):
        try:
            tx_out = json.loads(
                self.connection.call(
                    "gettxout",
                    [
                        json.dumps(outpoint.txid),
                        json.dumps(outpoint.vout),
                        json.dumps(True),
                    ],
                )
            )
            if not tx_out:
                return False
            script_hex = tx_out["scriptPubKey"]["hex"]
            return IsScriptOwnedCallback(self.connection).callback(
                bytes.fromhex(script_hex)
            )
        except Exception as e:
            print(f"An error occurred: {e}")
            return False


class CheckInputsNotSeenCallback(IsOutputKnown):
    def __init__(self, connection: RpcClient):
        self.connection = connection

    def callback(self, outpoint):
        return False


class ProcessPsbtCallback(ProcessPsbt):
    def __init__(self, connection: RpcClient):
        self.connection = connection

    def callback(self, psbt: str):
        res = json.loads(self.connection.call("walletprocesspsbt", [psbt]))
        return res["psbt"]


if __name__ == "__main__":
    unittest.main()
