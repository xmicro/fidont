package us.z1x.fidont.transport.provider

import us.z1x.fidont.cbor.Cbor
import us.z1x.fidont.ctap2.ES256

internal fun offerAndroidKey(preference: String, formats: List<String>, backup: Boolean): Boolean =
    !backup && preference == "direct" && (formats.isEmpty() || "android-key" in formats)

internal fun encodeAttestation(
    authData: ByteArray,
    signature: ByteArray,
    chain: List<ByteArray>?,
): ByteArray {
    val statement = mutableMapOf<String, Any>("alg" to ES256, "sig" to signature)
    if (chain != null) {
        require(chain.size >= 2 && chain.all { it.isNotEmpty() })
        statement["x5c"] = chain
    }
    return Cbor.encode(
        mapOf(
            "fmt" to if (chain == null) "packed" else "android-key",
            "attStmt" to statement,
            "authData" to authData,
        ),
    )
}
