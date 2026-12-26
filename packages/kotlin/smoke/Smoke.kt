// Compiles and runs the generated Kotlin bindings against the same fixtures
// as the Rust and Swift tests. This is a proof that the FFI contract works
// from Kotlin on the JVM; it is not the Kotlin SDK (see docs/design/ffi-contract.md).
import io.vchecklib.ffi.FfiException
import io.vchecklib.ffi.FfiInput
import io.vchecklib.ffi.FfiPolicy
import io.vchecklib.ffi.FfiPresentationContext
import io.vchecklib.ffi.FfiReport
import io.vchecklib.ffi.FfiResource
import io.vchecklib.ffi.FfiTrustPack
import io.vchecklib.ffi.FfiVerifier
import io.vchecklib.ffi.FfiVerifierConfig
import io.vchecklib.ffi.FfiVerifyContext
import io.vchecklib.ffi.coreVersion
import io.vchecklib.ffi.enabledFormats
import java.io.File
import kotlin.system.exitProcess

const val NOW = 1_798_243_200L
const val LIST_URL = "https://issuer.example.edu/statuslists/1"

var failures = 0

fun expect(what: String, actual: Any?, expected: Any?) {
    if (actual != expected) {
        failures += 1
        println("FAILED $what: $actual != $expected")
    }
}

fun FfiReport.code(id: String): String = checks.first { it.id == id }.code

fun main(args: Array<String>) {
    val root = File(args[0])
    fun text(name: String) = File(root, name).readText()
    fun bytes(name: String) = File(root, name).readBytes()

    expect("core version is reported", coreVersion().isNotEmpty(), true)
    expect("mdoc is enabled", enabledFormats().contains("mdoc"), true)

    // inspect: a report, never a decision.
    FfiVerifier(FfiVerifierConfig(fixedTime = NOW)).use { verifier ->
        val report = verifier.inspect(FfiInput.Text(text("fixtures/student-id-x5c.sdjwt")), null, null)
        expect("inspect verdict", report.verdict, "inspected")
        expect("inspect lists ten checks", report.checks.size, 10)
        expect("inspect does not evaluate trust", report.code("issuer_trust"), "TRUST_NOT_EVALUATED")
        expect("inspect reports no attributes", report.attributes.isEmpty(), true)
        val mdoc = verifier.inspect(FfiInput.Bytes(bytes("fixtures/student-id-issuer-signed.cbor")), null, null)
        expect("mdoc format", mdoc.format, "mso_mdoc")
        val tampered = verifier.inspect(FfiInput.Bytes(bytes("invalid/mdoc-tampered-element.cbor")), null, null)
        expect("tampered mdoc", tampered.verdict, "rejected")
    }

    // verify: trust pack, policy, session binding, status list.
    val pack = FfiTrustPack(bytes("trust/students.pack.jwt"), listOf(text("keys/pack-signer-jwk.json")), 7uL)
    val asked = FfiPresentationContext(nonce = "n-0S6_WzA2Mj", audience = "https://verifier.example.org")
    val policy = FfiPolicy(id = "student.eligibility")
    FfiVerifier(FfiVerifierConfig(fixedTime = NOW, trustPacks = listOf(pack))).use { verifier ->
        expect("trust pack version", verifier.trustPacks().single().version, 7uL)

        val context = FfiVerifyContext(presentation = asked)
        val accepted = verifier.verify(FfiInput.Text(text("verify/student.sdjwt")), null, policy, context)
        expect("verify verdict", accepted.verdict, "accepted")
        expect("issuer name source", accepted.issuer?.nameSource, "trusted_registry")
        expect("eligibility attribute", accepted.attributes.first { it.id == "studentEligibility" }.valueJson, "true")

        val unbound = verifier.verify(FfiInput.Text(text("verify/student.sdjwt")), null, policy, FfiVerifyContext())
        expect("no session values", unbound.verdict, "incomplete")

        val unknown = verifier.verify(FfiInput.Text(text("verify/unregistered-issuer.sdjwt")), null, policy, context)
        expect("unregistered issuer", unknown.verdict, "incomplete")
        expect("unregistered issuer code", unknown.code("issuer_trust"), "ISSUER_NOT_TRUSTED")

        // Status: the binding asks which list is needed, the host supplies it.
        val withStatus = FfiInput.Text(text("verify/status-valid.sdjwt"))
        expect("required resources", verifier.requiredResources(withStatus, null, context), listOf(LIST_URL))
        expect("status list missing", verifier.verify(withStatus, null, policy, context).verdict, "incomplete")
        val list = FfiResource(LIST_URL, bytes("status/list-1.jwt"), NOW - 60)
        val supplied = FfiVerifyContext(presentation = asked, resources = listOf(list))
        expect("status valid", verifier.verify(withStatus, null, policy, supplied).verdict, "accepted")
        val revoked = verifier.verify(FfiInput.Text(text("verify/status-revoked.sdjwt")), null, policy, supplied)
        expect("status revoked", revoked.verdict, "rejected")
        expect("status revoked code", revoked.code("credential_status"), "STATUS_REVOKED")

        try {
            verifier.verify(withStatus, null, FfiPolicy(id = "student.unknown"), context)
            expect("unknown policy throws", false, true)
        } catch (error: FfiException.InvalidPolicy) {
            expect("policy error names the policy", error.reason.contains("student.unknown"), true)
            expect("policy error has a message", error.message.isNullOrBlank(), false)
        }
    }

    // Configuration problems are errors, not reports.
    try {
        FfiVerifier(FfiVerifierConfig(trustPacks = listOf(pack.copy(minimumVersion = 8uL))))
        expect("rolled-back pack throws", false, true)
    } catch (error: FfiException.InvalidTrustPack) {
        expect("trust pack error gives a reason", error.reason.isNotBlank(), true)
    }

    if (failures > 0) {
        println("$failures Kotlin smoke checks failed")
        exitProcess(1)
    }
    println("Kotlin smoke test passed")
}
