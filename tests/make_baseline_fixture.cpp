#include "rescue/baseline.hpp"
#include "rescue/version.hpp"

#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: make-baseline-fixture OUTPUT\n";
        return 2;
    }
    rescue::BaselineDocument document;
    document.metadata.uuid = rescue::generateBaselineUuid();
    document.metadata.createdAtUnixMs = rescue::unixTimeMilliseconds();
    document.metadata.rescueVersion = rescue::kVersion;
    document.metadata.hostname = "test-fixture";
    document.metadata.osName = "test-fixture";
    document.metadata.kernel = "test-fixture";
    document.metadata.portable = true;
    document.metadata.calibrationSeconds = 0;
    document.metadata.provenance = "test-only-empty-fixture";
    document.metadata.policy = "operator-approval-required";
    if (document.metadata.uuid.empty()) {
        std::cerr << "could not generate fixture UUID\n";
        return 1;
    }
    std::string error;
    if (!rescue::atomicWriteFile(argv[1], rescue::baselineDocumentToJson(document, true),
                                 0600U, true, error)) {
        std::cerr << "could not write fixture: " << error << '\n';
        return 1;
    }
    return 0;
}
