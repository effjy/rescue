#include "rescue/baseline.hpp"
#include "rescue/version.hpp"
#include "rescue/util.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

std::string temporaryDirectory() {
    char path[] = "/tmp/rescue-baseline-test-XXXXXX";
    char* created = ::mkdtemp(path);
    return created ? std::string(created) : std::string();
}

rescue::BaselineDocument sampleDocument(bool portable = true) {
    rescue::BaselineDocument document;
    document.metadata.uuid = "123e4567-e89b-42d3-a456-426614174000";
    document.metadata.createdAtUnixMs = 1000;
    document.metadata.approvedAtUnixMs = 2000;
    document.metadata.rescueVersion = rescue::kVersion;
    document.metadata.hostname = "test-host";
    document.metadata.osName = "Test Linux";
    document.metadata.kernel = "Linux 1.2.3 x86_64";
    document.metadata.portable = portable;
    document.metadata.hostBinding = portable ? "" : std::string(64, 'a');
    document.metadata.calibrationSeconds = 30;
    document.metadata.provenance = "unit-test";
    document.metadata.policy = "operator-approved";
    document.inventory.listeners = {"tcp 0.0.0.0:22"};
    document.inventory.remotes = {"tcp 192.0.2.1:443"};
    document.inventory.modules = {"test_module"};
    document.inventory.mounts = {"/ [ext4] <- /dev/test"};
    document.inventory.processExecutables = {"/usr/bin/test"};
    document.inventory.criticalHashes = {{"/etc/passwd", "fingerprint"}};
    document.inventory.sysctls = {{"kernel.kptr_restrict", "2"}};
    document.inventory.persistenceEntries = {{"systemd-system|/etc/systemd/system/test.service", "sha256=test"}};
    document.inventory.packageIntegrity = {{"systemd-system|/etc/systemd/system/test.service",
                                             "ok;package=test;md5=abc;version=1.0;architecture=amd64;status=install ok installed"}};
    document.inventory.kernelTaint = 0;
    return document;
}

void testCanonicalAndRoundTrip(const std::string& directory) {
    auto document = sampleDocument();
    const std::string first = rescue::canonicalBaselinePayload(document);
    const std::string second = rescue::canonicalBaselinePayload(document);
    expect(first == second, "canonical payload is deterministic");

    const std::string encoded = rescue::baselineDocumentToJson(document, true);
    const auto parsed = rescue::baselineDocumentFromJson(encoded);
    expect(parsed.document.has_value(), "baseline document round-trips");
    if (parsed.document) {
        expect(rescue::canonicalBaselinePayload(*parsed.document) == first,
               "parsed baseline preserves canonical payload");
        expect(!parsed.document->signature.has_value(), "unsigned candidate remains unsigned");
    }

    std::string unsupported = encoded;
    const auto position = unsupported.find("\"schema_version\":2");
    expect(position != std::string::npos, "schema version field is found for test");
    if (position != std::string::npos) unsupported.replace(position, 18, "\"schema_version\":3");
    expect(!rescue::baselineDocumentFromJson(unsupported).document,
           "unsupported schema version is rejected");

    std::string unknownPayloadField = rescue::baselineDocumentToJson(document, false);
    const auto payloadPosition = unknownPayloadField.find("\"payload\":{");
    expect(payloadPosition != std::string::npos,
           "compact payload object is found for unknown-field test");
    if (payloadPosition != std::string::npos) {
        unknownPayloadField.insert(payloadPosition + std::string("\"payload\":{").size(),
                                   "\"unexpected\":true,");
    }
    const auto unknownResult = rescue::baselineDocumentFromJson(unknownPayloadField);
    expect(!unknownResult.document &&
               unknownResult.error.find("unknown field 'unexpected'") != std::string::npos,
           "unknown signed-payload fields are rejected rather than ignored");

    std::string unknownEnvelopeField = rescue::baselineDocumentToJson(document, false);
    const auto envelopePosition = unknownEnvelopeField.find('{');
    expect(envelopePosition != std::string::npos,
           "envelope object is found for unknown-field test");
    if (envelopePosition != std::string::npos) {
        unknownEnvelopeField.insert(envelopePosition + 1U, "\"unexpected\":true,");
    }
    expect(!rescue::baselineDocumentFromJson(unknownEnvelopeField).document,
           "unknown envelope fields are rejected");

    rescue::BaselineParseLimits small;
    small.maxInputBytes = 10;
    expect(!rescue::baselineDocumentFromJson(encoded, small).document,
           "oversized baseline input is rejected");

    auto legacy = sampleDocument();
    legacy.metadata.schemaVersion = 1U;
    legacy.inventory.persistenceEntries.clear();
    legacy.inventory.packageIntegrity.clear();
    const std::string legacyEncoded = rescue::baselineDocumentToJson(legacy, false);
    const auto legacyParsed = rescue::baselineDocumentFromJson(legacyEncoded);
    expect(legacyParsed.document && legacyParsed.document->metadata.schemaVersion == 1U,
           "schema-v1 baseline remains readable");
    if (legacyParsed.document) {
        expect(legacyParsed.document->inventory.persistenceEntries.empty() &&
                   legacyParsed.document->inventory.packageIntegrity.empty(),
               "schema-v1 baseline has no persistence policy");
    }

    const std::string path = directory + "/atomic.txt";
    std::string error;
    expect(rescue::atomicWriteFile(path, "first", 0600U, false, error),
           "atomic first write succeeds");
    error.clear();
    expect(!rescue::atomicWriteFile(path, "second", 0600U, false, error),
           "atomic no-overwrite policy rejects existing destination");
    std::ifstream input(path);
    std::string value;
    input >> value;
    expect(value == "first", "failed overwrite leaves original data intact");

    error.clear();
    expect(!rescue::atomicWriteFile(directory + "/missing/subdir/file", "data", 0600U,
                                    false, error),
           "atomic writer reports destination-directory failure");

    const std::string stamp1 = rescue::uniqueFileStamp();
    const std::string stamp2 = rescue::uniqueFileStamp();
    expect(stamp1 != stamp2,
           "report-capable unique file stamps must not collide within the same second/process");
}

void testSignatures(const std::string& directory) {
    const std::string private1 = directory + "/key1-private.pem";
    const std::string public1 = directory + "/key1-public.pem";
    const std::string private2 = directory + "/key2-private.pem";
    const std::string public2 = directory + "/key2-public.pem";
    std::string keyId1;
    std::string keyId2;
    std::string error;
    expect(rescue::generateEd25519KeyPair(private1, public1, false, keyId1, error),
           "first Ed25519 key pair is generated");
    error.clear();
    expect(rescue::generateEd25519KeyPair(private2, public2, false, keyId2, error),
           "second Ed25519 key pair is generated");
    expect(!keyId1.empty() && keyId1 != keyId2, "generated key identifiers are distinct");

    std::ifstream originalPrivateInput(private1, std::ios::binary);
    const std::string originalPrivate((std::istreambuf_iterator<char>(originalPrivateInput)),
                                      std::istreambuf_iterator<char>());
    std::ifstream originalPublicInput(public1, std::ios::binary);
    const std::string originalPublic((std::istreambuf_iterator<char>(originalPublicInput)),
                                     std::istreambuf_iterator<char>());
    const std::string impossiblePublic = directory + "/missing-public-dir/key.pem";
    std::string failedKeyId;
    error.clear();
    expect(!rescue::generateEd25519KeyPair(private1, impossiblePublic, true, failedKeyId, error),
           "forced key generation fails safely when the public-key staging path cannot be written");
    std::ifstream preservedPrivateInput(private1, std::ios::binary);
    const std::string preservedPrivate((std::istreambuf_iterator<char>(preservedPrivateInput)),
                                       std::istreambuf_iterator<char>());
    std::ifstream preservedPublicInput(public1, std::ios::binary);
    const std::string preservedPublic((std::istreambuf_iterator<char>(preservedPublicInput)),
                                      std::istreambuf_iterator<char>());
    expect(preservedPrivate == originalPrivate && preservedPublic == originalPublic,
           "failed forced key-pair replacement must preserve the previously usable pair");

    std::string replacementKeyId;
    error.clear();
    expect(rescue::generateEd25519KeyPair(private1, public1, true, replacementKeyId, error),
           "forced key-pair replacement succeeds as a staged pair transaction");
    expect(!replacementKeyId.empty() && replacementKeyId != keyId1,
           "successful forced replacement publishes a different key pair");
    auto replacementDocument = sampleDocument();
    error.clear();
    expect(rescue::signBaseline(replacementDocument, private1, error),
           "replacement private key signs after forced commit");
    std::string replacementVerifiedKey;
    error.clear();
    expect(rescue::verifyBaselineSignature(replacementDocument, public1, replacementVerifiedKey, error),
           "replacement public key matches committed private key");
    expect(replacementVerifiedKey == replacementKeyId,
           "forced replacement commits matching public/private key identifiers");
    keyId1 = replacementKeyId;

    struct stat status{};
    expect(::stat(private1.c_str(), &status) == 0 && (status.st_mode & 0777) == 0600,
           "private key permissions are restrictive");

    auto document = sampleDocument();
    error.clear();
    expect(rescue::signBaseline(document, private1, error), "baseline is signed");
    expect(document.signature && document.signature->keyId == keyId1,
           "signature records signer key ID");

    std::string verifiedKey;
    error.clear();
    expect(rescue::verifyBaselineSignature(document, public1, verifiedKey, error),
           "valid baseline signature verifies");
    expect(verifiedKey == keyId1, "verification returns expected key ID");

    error.clear();
    expect(!rescue::verifyBaselineSignature(document, public2, verifiedKey, error),
           "wrong public key is rejected");

    auto legacySigned = sampleDocument();
    legacySigned.metadata.schemaVersion = 1U;
    legacySigned.inventory.persistenceEntries.clear();
    legacySigned.inventory.packageIntegrity.clear();
    error.clear();
    expect(rescue::signBaseline(legacySigned, private1, error),
           "schema-v1 baseline can still be signed");
    const std::string legacyJson = rescue::baselineDocumentToJson(legacySigned, false);
    const auto legacyRoundTrip = rescue::baselineDocumentFromJson(legacyJson);
    expect(legacyRoundTrip.document.has_value(), "signed schema-v1 baseline round-trips");
    if (legacyRoundTrip.document) {
        error.clear();
        expect(rescue::verifyBaselineSignature(*legacyRoundTrip.document, public1,
                                               verifiedKey, error),
               "existing schema-v1 signature remains verifiable");
    }

    auto tampered = document;
    tampered.inventory.modules.insert("evil_module");
    error.clear();
    expect(!rescue::verifyBaselineSignature(tampered, public1, verifiedKey, error),
           "one-field tampering invalidates signature");

    const auto validStatus = rescue::verifyBaselineForHost(document, public1);
    expect(validStatus.state == rescue::BaselineState::SignedValid,
           "portable signed baseline is valid on current host");

    auto unapproved = document;
    unapproved.metadata.approvedAtUnixMs.reset();
    unapproved.signature.reset();
    error.clear();
    expect(rescue::signBaseline(unapproved, private1, error),
           "unapproved fixture can be cryptographically signed");
    expect(rescue::verifyBaselineForHost(unapproved, public1).state ==
               rescue::BaselineState::SignedInvalid,
           "valid signature without approval semantics is rejected");

    auto mismatch = sampleDocument(false);
    mismatch.metadata.hostBinding = std::string(64, 'f');
    mismatch.signature.reset();
    error.clear();
    expect(rescue::signBaseline(mismatch, private1, error), "host-mismatch fixture is signed");
    const auto mismatchStatus = rescue::verifyBaselineForHost(mismatch, public1);
    expect(mismatchStatus.state == rescue::BaselineState::HostMismatch,
           "valid signature with different host binding reports host mismatch");
}

} // namespace

int main() {
    const std::string directory = temporaryDirectory();
    expect(!directory.empty(), "temporary test directory is created");
    if (!directory.empty()) {
        testCanonicalAndRoundTrip(directory);
        testSignatures(directory);
        std::error_code cleanupError;
        std::filesystem::remove_all(directory, cleanupError);
        expect(!cleanupError, "temporary test directory cleanup succeeds");
    }

    if (failures != 0) {
        std::cerr << failures << " baseline test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue baseline tests passed.\n";
    return EXIT_SUCCESS;
}
