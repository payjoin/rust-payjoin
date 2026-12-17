package org.payjoindevkit

import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.double
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Full BIP 77 v2↔v2 round trip against the in-process directory, OHTTP relay,
 * and bitcoind. Mirrors `payjoin-ffi/python/test/test_payjoin_integration_test.py`
 * (`test_integration_v2_to_v2_*`): same RPC sequence, same receiver checklist,
 * same final assertions, plus an explicit check that the broadcast transaction
 * spends coins from both wallets. The round trip runs once with validation
 * callbacks and once with the nonblocking extract/apply checklist API, each
 * both classic and with BIP 77's post-quantum layer.
 *
 * Every [TestServices] call takes a global runtime mutex and blocks, so sender
 * and receiver are driven strictly in sequence.
 */
class IntegrationTests {
    @Test
    fun receiverPendingFallbackCloseSync() = runScenario { proposal, persister ->
        proposal.cancel().use { transition ->
            assertNotNull(transition.save(persister)).use { pending ->
                assertTrue(pending.fallbackTx().isNotEmpty())
                replayReceiverEventLog(persister).use {
                    assertIs<ReceiveSession.ReceiverPendingFallback>(it.state())
                }
                assertFalse(persister.closed)
                pending.closeSession().use { it.save(persister) }
                assertTrue(persister.closed)
                replayReceiverEventLog(persister).use { assertIs<ReceiveSession.Closed>(it.state()) }
            }
        }
    }

    @Test
    fun receiverPendingFallbackCloseAsync() = runScenario { proposal, persister ->
        runBlocking {
            withTimeout(15_000) {
                // Use the same persisted proposal history through the async interface.
                val asyncPersister = ControlledAsyncPersister()
                asyncPersister.events.addAll(persister.load())
                proposal.cancel().use { transition ->
                    assertNotNull(transition.saveAsync(asyncPersister)).use { pending ->
                        assertTrue(pending.fallbackTx().isNotEmpty())
                        replayReceiverEventLogAsync(asyncPersister).use {
                            assertIs<ReceiveSession.ReceiverPendingFallback>(it.state())
                        }
                        assertFalse(asyncPersister.closed)
                        pending.closeSession().use { transition ->
                            asyncPersister.gated("close") { transition.saveAsync(asyncPersister) }
                        }
                        assertTrue(asyncPersister.closed)
                        replayReceiverEventLogAsync(asyncPersister).use {
                            assertIs<ReceiveSession.Closed>(it.state())
                        }
                    }
                }
            }
        }
    }

    @Test
    fun v2ToV2PayjoinCallback() = runScenario(mode = TransitionMode.Callback)

    @Test
    fun v2ToV2PayjoinNonblocking() = runScenario(mode = TransitionMode.Nonblocking)

    @Test
    fun v2ToV2TaprootPayjoin() = runScenario(initEnv = ::initBitcoindSenderReceiverTaproot)

    @Test
    fun v2ToV2PostQuantumPayjoinCallback() = runScenario(mode = TransitionMode.Callback, postQuantum = true)

    @Test
    fun v2ToV2PostQuantumPayjoinNonblocking() = runScenario(mode = TransitionMode.Nonblocking, postQuantum = true)

    @Test
    fun v2ToV2PostQuantumTaprootPayjoin() =
        runScenario(initEnv = ::initBitcoindSenderReceiverTaproot, postQuantum = true)

    private fun runScenario(
        mode: TransitionMode = TransitionMode.Callback,
        initEnv: () -> BitcoindEnv = ::initBitcoindSenderReceiver,
        postQuantum: Boolean = false,
        cancelReceiver: ((PayjoinProposal, InMemoryReceiverPersister) -> Unit)? = null,
    ) {
        initTracing()
        TestServices.initialize().use { services ->
            services.waitForServicesReady()
            val directory = services.directoryUrl()
            val relay = services.ohttpRelayUrl()
            services.fetchOhttpKeys().use { ohttpKeys ->
                TestHttp(services).use { http ->
                    initEnv().use { env ->
                        env.getSender().use { senderRpc ->
                            env.getReceiver().use { receiverRpc ->
                                runV2ToV2(
                                    http,
                                    directory,
                                    relay,
                                    ohttpKeys,
                                    senderRpc,
                                    receiverRpc,
                                    cancelReceiver,
                                    mode,
                                    postQuantum,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    private fun runV2ToV2(
        http: TestHttp,
        directory: String,
        relay: String,
        ohttpKeys: OhttpKeys,
        senderRpc: RpcClient,
        receiverRpc: RpcClient,
        cancelReceiver: ((PayjoinProposal, InMemoryReceiverPersister) -> Unit)?,
        mode: TransitionMode,
        postQuantum: Boolean,
    ) {
        val receiverAddress = Json.parseToJsonElement(rpc(receiverRpc, "getnewaddress")).jsonPrimitive.content
        val senderOutpoints = listOutpoints(senderRpc)
        val receiverOutpoints = listOutpoints(receiverRpc)
        val recvPersister = InMemoryReceiverPersister()
        val sendPersister = InMemorySenderPersister()

        // **********************
        // Inside the Receiver:
        val session = ReceiverBuilder(receiverAddress, directory, ohttpKeys).use { builder ->
            if (postQuantum) {
                createPqReceiver(builder, recvPersister, http, relay)
            } else {
                builder.build().use { it.save(recvPersister) }
            }
        }
        session.use {
            val firstPoll = pollReceiver(session, recvPersister, http, relay)
            assertEquals(null, firstPoll, "receiver mailbox should be empty before the sender posts")

            // **********************
            // Inside the Sender:
            val pjUri = session.pjUri()
            pjUri.use {
                assertEquals(postQuantum, "PQ1" in pjUri.pjEndpoint(), "pj endpoint: ${pjUri.pjEndpoint()}")
                val pqKeys = if (postQuantum) fetchPqKeys(pjUri, http, relay) else null
                val originalPsbt = buildSweepPsbt(senderRpc, pjUri)
                val withReplyKey = SenderBuilder(originalPsbt, pjUri).use { classicBuilder ->
                    val senderBuilder = pqKeys?.use { classicBuilder.withPqKeys(it) } ?: classicBuilder
                    try {
                        senderBuilder.buildRecommended(1000u).use { it.save(sendPersister) }
                    } finally {
                        if (senderBuilder !== classicBuilder) senderBuilder.close()
                    }
                }
                withReplyKey.use {
                    val pollingForProposal = withReplyKey.createV2PostRequest(relay).useDisposable { posted ->
                        val body = http.post(posted.request)
                        val polling = withReplyKey.processResponse(body, posted.ohttpCtx).use { it.save(sendPersister) }
                        assertEquals(if (postQuantum) 9728 else 8192, posted.request.body.size)
                        polling
                    }
                    pollingForProposal.use {
                        // **********************
                        // Inside the Receiver:
                        val payjoinProposal = waitForReceiverProposal(session, recvPersister, http, relay, receiverRpc, mode)
                        payjoinProposal.use {
                            if (cancelReceiver != null) {
                                cancelReceiver(payjoinProposal, recvPersister)
                                return
                            }
                            val monitor = payjoinProposal.createPostRequest(relay).useDisposable { posted ->
                                val body = http.post(posted.request)
                                payjoinProposal.processResponse(body, posted.clientResponse).use { transition ->
                                    transition.save(recvPersister)
                                }
                            }
                            monitor.use {
                                // **********************
                                // Inside the Sender:
                                val psbtBase64 = waitForSenderProposal(pollingForProposal, sendPersister, http, relay)
                                val finalTx = finishPayjoin(
                                    senderRpc,
                                    receiverRpc,
                                    psbtBase64,
                                    senderOutpoints,
                                    receiverOutpoints,
                                )

                                // **********************
                                // Inside the Receiver:
                                closeReceiver(monitor, recvPersister, finalTx)
                            }
                        }
                    }
                }
            }
        }

        recvPersister.closeSession()
        sendPersister.closeSession()
    }

    /**
     * Learns the directory's post-quantum OHTTP configuration, stores the receiver's key message,
     * and saves the initial session, which then offers the post-quantum layer in its Payjoin URI.
     */
    private fun createPqReceiver(
        builder: ReceiverBuilder,
        recvPersister: InMemoryReceiverPersister,
        http: TestHttp,
        relay: String,
    ): Initialized {
        val pqOhttpKeys = builder.createPqConfigRequest(relay).useDisposable { requestResponse ->
            val body = http.post(requestResponse.request)
            builder.processPqConfigResponse(body, requestResponse.clientResponse)
        }
        return assertNotNull(pqOhttpKeys, "directory should offer a post-quantum configuration").use { keys ->
            builder.withPostQuantum(keys).use { pqBuilder ->
                pqBuilder.createKeyRequest(relay).useDisposable { requestResponse ->
                    val body = http.post(requestResponse.request)
                    when (val step = pqBuilder.processKeyResponse(body, requestResponse.clientResponse)) {
                        is PqKeyPostStep.Stored -> step.inner.use { it.save(recvPersister) }
                        is PqKeyPostStep.Retry -> {
                            step.destroy()
                            fail("directory should store the key message")
                        }
                    }
                }
            }
        }
    }

    /** Fetches the receiver's post-quantum keys for [pjUri], as a sender does before funding the PSBT. */
    private fun fetchPqKeys(pjUri: PjUri, http: TestHttp, relay: String): PqKeys {
        val configFetch = assertNotNull(pjUri.pqConfigFetch(), "PQ Payjoin URI should offer a config fetch")
        return configFetch.use {
            configFetch.createRequest(relay).useDisposable { request ->
                val step = configFetch.processResponse(ByteArray(1), request.ohttpCtx)
                if (step !is PqConfigFetchStep.Retry) {
                    step.destroy()
                    fail("a 1-byte response should be retried, got $step")
                }
                step.use { assertTrue(it.inner.isOhttpDecapsulationFailure()) }
            }
            // The step is still there to ask again.
            val keyFetch = configFetch.createRequest(relay).useDisposable { request ->
                val body = http.post(request.request)
                val step = configFetch.processResponse(body, request.ohttpCtx)
                if (step !is PqConfigFetchStep.Ready) {
                    step.destroy()
                    fail("directory should list a post-quantum configuration, got $step")
                }
                // Ready retains step.inner as the return value; destroying the enum would free that handle.
                step.inner
            }
            keyFetch.use {
                keyFetch.createRequest(relay).useDisposable { request ->
                    val body = http.post(request.request)
                    val step = keyFetch.processResponse(body, request.ohttpCtx)
                    if (step !is PqKeyFetchStep.Ready) {
                        step.destroy()
                        fail("receiver's post-quantum keys should be ready, got $step")
                    }
                    // Ready retains step.inner as the return value; destroying the enum would free that handle.
                    step.inner
                }
            }
        }
    }

    private fun pollReceiver(
        session: Initialized,
        recvPersister: InMemoryReceiverPersister,
        http: TestHttp,
        relay: String,
    ): UncheckedOriginalPayload? {
        return session.createPollRequest(relay).useDisposable { requestResponse ->
            val body = http.post(requestResponse.request)
            session.processResponse(body, requestResponse.clientResponse).use { transition ->
                when (val outcome = transition.save(recvPersister)) {
                    // Progress retains outcome.inner as the return value; destroying the enum would free that handle.
                    is InitializedTransitionOutcome.Progress -> outcome.inner
                    is InitializedTransitionOutcome.Stasis -> {
                        outcome.destroy()
                        null
                    }
                }
            }
        }
    }

    private fun waitForReceiverProposal(
        session: Initialized,
        recvPersister: InMemoryReceiverPersister,
        http: TestHttp,
        relay: String,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val deadline = System.nanoTime() + POLL_TIMEOUT_NS
        var attempts = 0
        while (System.nanoTime() < deadline) {
            attempts += 1
            val original = pollReceiver(session, recvPersister, http, relay)
            if (original != null) {
                return original.use { processUncheckedProposal(it, recvPersister, receiverRpc, mode) }
            }
            Thread.sleep(POLL_SLEEP_MS)
        }
        fail("Timed out waiting for sender original after $attempts poll(s)")
    }

    private fun processUncheckedProposal(
        proposal: UncheckedOriginalPayload,
        recvPersister: InMemoryReceiverPersister,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val transition = when (mode) {
            TransitionMode.Callback -> proposal.checkBroadcastSuitability(null, MempoolAcceptanceCallback(receiverRpc))
            TransitionMode.Nonblocking -> {
                val canBroadcast = MempoolAcceptanceCallback(receiverRpc)
                    .callback(proposal.extractTxToCheckBroadcastSuitability())
                proposal.applyBroadcastSuitability(null, canBroadcast)
            }
        }
        val maybeInputsOwned = transition.use { it.save(recvPersister) }
        return maybeInputsOwned.use { processMaybeInputsOwned(it, recvPersister, receiverRpc, mode) }
    }

    private fun processMaybeInputsOwned(
        proposal: MaybeInputsOwned,
        recvPersister: InMemoryReceiverPersister,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val transition = when (mode) {
            TransitionMode.Callback -> proposal.checkInputsNotOwned(IsInputOwnedCallback(receiverRpc))
            TransitionMode.Nonblocking -> proposal.inputsOwnedChecklist().useAll { checklist ->
                checklist.map { it.mark(IsInputOwnedCallback(receiverRpc).callback(it.value())) }
                    .useAll { proposal.applyInputsOwnedChecklist(it) }
            }
        }
        val maybeInputsSeen = transition.use { it.save(recvPersister) }
        return maybeInputsSeen.use { processMaybeInputsSeen(it, recvPersister, receiverRpc, mode) }
    }

    private fun processMaybeInputsSeen(
        proposal: MaybeInputsSeen,
        recvPersister: InMemoryReceiverPersister,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val transition = when (mode) {
            TransitionMode.Callback -> proposal.checkNoInputsSeenBefore(CheckInputsNotSeenCallback())
            TransitionMode.Nonblocking -> proposal.inputsSeenChecklist().useAll { checklist ->
                checklist.map { it.mark(CheckInputsNotSeenCallback().callback(it.value())) }
                    .useAll { proposal.applyInputsSeenChecklist(it) }
            }
        }
        val outputsUnknown = transition.use { it.save(recvPersister) }
        return outputsUnknown.use { processOutputsUnknown(it, recvPersister, receiverRpc, mode) }
    }

    private fun processOutputsUnknown(
        proposal: OutputsUnknown,
        recvPersister: InMemoryReceiverPersister,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val transition = when (mode) {
            TransitionMode.Callback -> proposal.identifyReceiverOutputs(IsScriptOwnedCallback(receiverRpc))
            TransitionMode.Nonblocking -> proposal.outputsOwnedChecklist().useAll { checklist ->
                checklist.map { it.mark(IsScriptOwnedCallback(receiverRpc).callback(it.value())) }
                    .useAll { proposal.applyOutputsOwnedChecklist(it) }
            }
        }
        val wantsOutputs = transition.use { it.save(recvPersister) }
        return wantsOutputs.use { processWantsOutputs(it, recvPersister, receiverRpc, mode) }
    }

    private fun processWantsOutputs(
        proposal: WantsOutputs,
        recvPersister: InMemoryReceiverPersister,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val wantsInputs = proposal.commitOutputs().use { it.save(recvPersister) }
        return wantsInputs.use { processWantsInputs(it, recvPersister, receiverRpc, mode) }
    }

    private fun processWantsInputs(
        proposal: WantsInputs,
        recvPersister: InMemoryReceiverPersister,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val inputs = getInputs(receiverRpc)
        val wantsFeeRange = try {
            proposal.contributeInputs(inputs).use { contributed ->
                contributed.commitInputs().use { it.save(recvPersister) }
            }
        } finally {
            inputs.forEach { it.close() }
        }
        return wantsFeeRange.use { processWantsFeeRange(it, recvPersister, receiverRpc, mode) }
    }

    private fun processWantsFeeRange(
        proposal: WantsFeeRange,
        recvPersister: InMemoryReceiverPersister,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val provisional = proposal.applyFeeRange(1u, 10u).use { it.save(recvPersister) }
        return provisional.use { processProvisionalProposal(it, recvPersister, receiverRpc, mode) }
    }

    private fun processProvisionalProposal(
        proposal: ProvisionalProposal,
        recvPersister: InMemoryReceiverPersister,
        receiverRpc: RpcClient,
        mode: TransitionMode,
    ): PayjoinProposal {
        val transition = when (mode) {
            TransitionMode.Callback -> proposal.finalizeProposal(ProcessPsbtCallback(receiverRpc))
            TransitionMode.Nonblocking -> {
                val signedPsbt = ProcessPsbtCallback(receiverRpc).callback(proposal.psbtToSign())
                proposal.finalizeSignedProposal(signedPsbt)
            }
        }
        return transition.use { it.save(recvPersister) }
    }

    private fun waitForSenderProposal(
        pollingForProposal: PollingForProposal,
        sendPersister: InMemorySenderPersister,
        http: TestHttp,
        relay: String,
    ): String {
        val deadline = System.nanoTime() + POLL_TIMEOUT_NS
        var attempts = 0
        var sender = pollingForProposal
        while (System.nanoTime() < deadline) {
            attempts += 1
            val outcome = sender.createPollRequest(relay).useDisposable { pollReq ->
                val body = http.post(pollReq.request)
                sender.processResponse(body, pollReq.ohttpCtx).use { it.save(sendPersister) }
            }
            when (outcome) {
                // Progress returns a PSBT string, not a live handle; same rule as receiver Progress — do not destroy.
                is PollingForProposalTransitionOutcome.Progress -> return outcome.psbtBase64
                is PollingForProposalTransitionOutcome.Stasis -> {
                    if (sender !== pollingForProposal) {
                        sender.close()
                    }
                    sender = outcome.inner
                    Thread.sleep(POLL_SLEEP_MS)
                }
            }
        }
        fail("Timed out waiting for receiver proposal after $attempts poll(s)")
    }

    private fun finishPayjoin(
        senderRpc: RpcClient,
        receiverRpc: RpcClient,
        psbtBase64: String,
        senderOutpoints: Set<OutpointRef>,
        receiverOutpoints: Set<OutpointRef>,
    ): ByteArray {
        val payjoinPsbt = Json.parseToJsonElement(rpc(senderRpc, "walletprocesspsbt", jstr(psbtBase64)))
            .jsonObject.getValue("psbt").jsonPrimitive.content
        val finalPsbt = Json.parseToJsonElement(rpc(senderRpc, "finalizepsbt", jstr(payjoinPsbt), "false"))
            .jsonObject.getValue("psbt").jsonPrimitive.content
        val finalTxHex = Json.parseToJsonElement(rpc(senderRpc, "finalizepsbt", jstr(finalPsbt), "true"))
            .jsonObject.getValue("hex").jsonPrimitive.content
        val txid = Json.parseToJsonElement(rpc(senderRpc, "sendrawtransaction", jstr(finalTxHex)))
            .jsonPrimitive.content
        assertTrue(txid.isNotEmpty(), "sendrawtransaction should accept the payjoin")

        val networkFees = Json.parseToJsonElement(rpc(senderRpc, "decodepsbt", jstr(finalPsbt)))
            .jsonObject.getValue("fee").jsonPrimitive.double
        val decodedTx = Json.parseToJsonElement(rpc(senderRpc, "decoderawtransaction", jstr(finalTxHex)))
            .jsonObject
        val vins = decodedTx.getValue("vin").jsonArray
        val vouts = decodedTx.getValue("vout").jsonArray
        assertEquals(2, vins.size)
        assertEquals(1, vouts.size)

        val spent = vins.map { vin ->
            val obj = vin.jsonObject
            OutpointRef(
                obj.getValue("txid").jsonPrimitive.content,
                obj.getValue("vout").jsonPrimitive.double.toInt().toUInt(),
            )
        }.toSet()
        assertTrue(spent.any { it in senderOutpoints }, "final tx should spend a sender input")
        assertTrue(spent.any { it in receiverOutpoints }, "final tx should spend a receiver input")

        val receiverPending = Json.parseToJsonElement(rpc(receiverRpc, "getbalances"))
            .jsonObject.getValue("mine").jsonObject.getValue("untrusted_pending").jsonPrimitive.double
        assertEquals(100.0 - networkFees, receiverPending, 1e-6)
        val senderBalance = Json.parseToJsonElement(rpc(senderRpc, "getbalance")).jsonPrimitive.double
        assertEquals(0.0, senderBalance, 1e-6)
        return HexFormat.of().parseHex(finalTxHex)
    }

    /**
     * Classifies the broadcast Payjoin, then closes the replayed session with the resolution, as
     * a wallet that replays its open sessions would.
     */
    private fun closeReceiver(monitor: Monitor, recvPersister: InMemoryReceiverPersister, finalTx: ByteArray) {
        assertNotNull(monitor.classifyTx(finalTx), "Monitor should classify the Payjoin").use { resolution ->
            assertEquals(ResolvedBy.PAYJOIN, resolution.resolvedBy())
        }
        val replayed = replayReceiverEventLog(recvPersister).state()
        assertIs<ReceiveSession.Monitor>(replayed)
        assertNotNull(classifyReceiverTx(replayed, finalTx), "Replayed session should classify the Payjoin")
            .use { resolution ->
                assertEquals(ResolvedBy.PAYJOIN, resolution.resolvedBy())
                closeReceiverSession(replayed, resolution).use { it.save(recvPersister) }
            }
        assertTrue(recvPersister.closed, "closing should close the persister")
        assertIs<ReceiveSession.Closed>(replayReceiverEventLog(recvPersister).state())
    }
}

/** Drives receiver validation through callbacks or through the extract/apply checklist API. */
private enum class TransitionMode {
    Callback,
    Nonblocking,
}

private const val POLL_SLEEP_MS = 250L
private const val POLL_TIMEOUT_NS = 30_000_000_000L

private data class OutpointRef(val txid: String, val vout: UInt)

private inline fun <T : AutoCloseable, R> List<T>.useAll(block: (List<T>) -> R): R =
    try {
        block(this)
    } finally {
        forEach { it.close() }
    }

private fun rpc(client: RpcClient, method: String, vararg params: String?): String =
    client.call(method, params.toList())

// String-valued RPC params go through jstr(); JSON structure ([], objects, numbers, true/false) is passed raw.
private fun jstr(value: String): String = buildString {
    append('"')
    for (ch in value) {
        when (ch) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            else -> append(ch)
        }
    }
    append('"')
}

private fun buildSweepPsbt(sender: RpcClient, pjUri: PjUri): String {
    val outputs = "{${jstr(pjUri.address())}:50}"
    val options = """{"lockUnspents":true,"fee_rate":10,"subtractFeeFromOutputs":[0]}"""
    val psbt = Json.parseToJsonElement(
        rpc(sender, "walletcreatefundedpsbt", "[]", outputs, "0", options),
    ).jsonObject.getValue("psbt").jsonPrimitive.content
    return Json.parseToJsonElement(rpc(sender, "walletprocesspsbt", jstr(psbt), "true", jstr("ALL"), "false"))
        .jsonObject.getValue("psbt").jsonPrimitive.content
}

private fun getInputs(rpcConnection: RpcClient): List<InputPair> {
    val utxos = Json.parseToJsonElement(rpc(rpcConnection, "listunspent")).jsonArray
    return utxos.map { utxo ->
        val obj = utxo.jsonObject
        val txid = obj.getValue("txid").jsonPrimitive.content
        val vout = obj.getValue("vout").jsonPrimitive.double.toInt().toUInt()
        val scriptPubkey = HexFormat.of().parseHex(obj.getValue("scriptPubKey").jsonPrimitive.content)
        val amountSat = kotlin.math.round(obj.getValue("amount").jsonPrimitive.double * 100_000_000.0).toULong()
        val txout = TxOut(amountSat, scriptPubkey)
        // OP_1 OP_PUSHBYTES_32 <key> is a P2TR output
        if (obj.getValue("scriptPubKey").jsonPrimitive.content.startsWith("5120")) {
            InputPair.newP2trKeyspend(txout, OutPoint(txid, vout))
        } else {
            InputPair.newP2wpkh(txout, OutPoint(txid, vout))
        }
    }
}

private fun listOutpoints(client: RpcClient): Set<OutpointRef> =
    Json.parseToJsonElement(rpc(client, "listunspent")).jsonArray.map { utxo ->
        val obj = utxo.jsonObject
        OutpointRef(
            obj.getValue("txid").jsonPrimitive.content,
            obj.getValue("vout").jsonPrimitive.double.toInt().toUInt(),
        )
    }.toSet()

private class MempoolAcceptanceCallback(private val connection: RpcClient) : CanBroadcast {
    override fun callback(tx: ByteArray): Boolean {
        return try {
            val hexTx = HexFormat.of().formatHex(tx)
            Json.parseToJsonElement(rpc(connection, "testmempoolaccept", "[${jstr(hexTx)}]"))
                .jsonArray[0]
                .jsonObject.getValue("allowed").jsonPrimitive.boolean
        } catch (_: Exception) {
            false
        }
    }
}

private class IsScriptOwnedCallback(private val connection: RpcClient) : IsScriptOwned {
    override fun callback(script: ByteArray): Boolean {
        val decoded = Json.parseToJsonElement(
            rpc(connection, "decodescript", jstr(HexFormat.of().formatHex(script))),
        ).jsonObject
        val candidates = mutableListOf<String>()
        decoded["address"]?.jsonPrimitive?.contentOrNull?.let { candidates.add(it) }
        decoded["addresses"]?.jsonArray?.forEach { item ->
            if (item.jsonPrimitive.isString) candidates.add(item.jsonPrimitive.content)
        }
        decoded["p2sh"]?.jsonPrimitive?.contentOrNull?.let { candidates.add(it) }
        decoded["segwit"]?.jsonObject?.let { segwit ->
            segwit["address"]?.jsonPrimitive?.contentOrNull?.let { candidates.add(it) }
            segwit["addresses"]?.jsonArray?.forEach { item ->
                if (item.jsonPrimitive.isString) candidates.add(item.jsonPrimitive.content)
            }
        }
        return candidates.any { addr ->
            Json.parseToJsonElement(rpc(connection, "getaddressinfo", jstr(addr)))
                .jsonObject["ismine"]?.jsonPrimitive?.booleanOrNull == true
        }
    }
}

private class IsInputOwnedCallback(private val connection: RpcClient) : IsInputOwned {
    override fun callback(outpoint: OutPoint): Boolean {
        val txOut = Json.parseToJsonElement(
            rpc(
                connection,
                "gettxout",
                jstr(outpoint.txid),
                outpoint.vout.toString(),
                "true",
            ),
        )
        if (txOut is JsonNull) return false
        val scriptHex = txOut.jsonObject.getValue("scriptPubKey").jsonObject.getValue("hex").jsonPrimitive.content
        return IsScriptOwnedCallback(connection).callback(HexFormat.of().parseHex(scriptHex))
    }
}

private class CheckInputsNotSeenCallback : IsOutputKnown {
    override fun callback(outpoint: OutPoint): Boolean = false
}

private class ProcessPsbtCallback(private val connection: RpcClient) : ProcessPsbt {
    override fun callback(psbt: String): String =
        Json.parseToJsonElement(rpc(connection, "walletprocesspsbt", jstr(psbt)))
            .jsonObject.getValue("psbt").jsonPrimitive.content
}
