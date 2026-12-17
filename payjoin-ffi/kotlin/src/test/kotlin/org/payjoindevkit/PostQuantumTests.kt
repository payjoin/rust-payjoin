package org.payjoindevkit

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PostQuantumTests {
    private fun receiverBuilder(): ReceiverBuilder =
        ReceiverBuilder(
            "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
            "https://example.com",
            OhttpKeys.decode(ohttpKeysData),
        )

    @Test
    fun pqOhttpKeysRoundTrip() {
        assertContentEquals(pqConfigData, PqOhttpKeys.decode(pqConfigData).encode())
    }

    @Test
    fun retryCarriesTheError() {
        val pqOhttpKeys = PqOhttpKeys.decode(pqConfigData)
        val pqBuilder = receiverBuilder().withPostQuantum(pqOhttpKeys)
        val request = pqBuilder.createKeyRequest("https://example.com")
        val step = pqBuilder.processKeyResponse(ByteArray(1), request.clientResponse)
        val retry = assertIs<PqKeyPostStep.Retry>(step)
        assertTrue(retry.inner.isOhttpDecapsulationFailure())
        // The builder is still there to ask again.
        pqBuilder.createKeyRequest("https://example.com")
    }
}
