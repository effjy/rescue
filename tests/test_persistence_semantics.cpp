#include "rescue/persistence_semantics.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

std::string regular(const std::string& mode, const std::string& uid,
                    const std::string& gid, const std::string& size,
                    const std::string& mtime, const std::string& hash,
                    const std::string& extra = {}) {
    return "mode=" + mode + ";uid=" + uid + ";gid=" + gid + ";size=" + size +
        ";mtime=" + mtime + ";sha256=" + hash +
        ";category=systemd-system" + extra;
}
}

int main() {
    using rescue::PersistenceChangeClass;

    const std::string hashA(64U, 'a');
    const std::string hashB(64U, 'b');
    const std::string original = regular("644", "0", "0", "100", "10", hashA);
    auto result = rescue::assessPersistenceChange(original, original);
    require(result.classification == PersistenceChangeClass::Unchanged,
            "identical fingerprint remains unchanged");

    result = rescue::assessPersistenceChange(
        original, regular("644", "0", "0", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::ContentEquivalentRewrite,
            "mtime-only regular-file rewrite is informational");
    require(rescue::persistenceChangedFieldsText(result) == "mtime",
            "mtime-only rewrite reports the changed field");
    const auto informational = rescue::decidePersistencePolicy(
        original, regular("644", "0", "0", "100", "11", hashA));
    require(!informational.createFinding && informational.emitInformationalObservation,
            "content-equivalent rewrite creates INFO state but no scored finding");


    const std::string watch22ChromeSourceBefore =
        "mode=644;uid=0;gid=0;size=334;mtime=1785757150;"
        "sha256=4377e894b3e7956b74d467118164b7023e9b0f0f4c151e464d00991e30f924ac;"
        "category=apt-source";
    const std::string watch22ChromeSourceAfter =
        "mode=644;uid=0;gid=0;size=334;mtime=1785843333;"
        "sha256=4377e894b3e7956b74d467118164b7023e9b0f0f4c151e464d00991e30f924ac;"
        "category=apt-source";
    result = rescue::assessPersistenceChange(watch22ChromeSourceBefore,
                                               watch22ChromeSourceAfter);
    require(result.classification == PersistenceChangeClass::ContentEquivalentRewrite,
            "Watch 22 Chrome source atomic rewrite is informational");

    const std::string watch22ChromeKeyBefore =
        "mode=644;uid=0;gid=0;size=6214;mtime=1785757150;"
        "sha256=5279f80f139fcf962ac44abc4b79b67d14807c8f5a6d9ec8e9e3f7023532961d;"
        "category=apt-trust";
    const std::string watch22ChromeKeyAfter =
        "mode=644;uid=0;gid=0;size=6214;mtime=1785843333;"
        "sha256=5279f80f139fcf962ac44abc4b79b67d14807c8f5a6d9ec8e9e3f7023532961d;"
        "category=apt-trust";
    result = rescue::assessPersistenceChange(watch22ChromeKeyBefore,
                                               watch22ChromeKeyAfter);
    require(result.classification == PersistenceChangeClass::ContentEquivalentRewrite,
            "Watch 22 Chrome keyring atomic rewrite is informational");

    result = rescue::assessPersistenceChange(
        original, regular("600", "0", "0", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "mode change remains suspicious");
    const auto suspicious = rescue::decidePersistencePolicy(
        original, regular("600", "0", "0", "100", "11", hashA));
    require(suspicious.createFinding && !suspicious.emitInformationalObservation,
            "security metadata change remains a scored finding");

    result = rescue::assessPersistenceChange(
        original, regular("644", "1000", "0", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "owner change remains suspicious");


    result = rescue::assessPersistenceChange(
        original,
        std::string("mode=644;uid=0;gid=0;size=100;mtime=11;sha256=") +
            hashA + ";category=cron");
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "persistence category change remains suspicious");

    result = rescue::assessPersistenceChange(
        original, regular("644", "0", "1000", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "group change remains suspicious");

    result = rescue::assessPersistenceChange(
        original, regular("644", "0", "0", "101", "11", hashB));
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "content and size change remain suspicious");

    const std::string symlink =
        "mode=777;uid=0;gid=0;size=10;mtime=10;target=/safe;category=systemd-system";
    result = rescue::assessPersistenceChange(
        symlink,
        "mode=777;uid=0;gid=0;size=10;mtime=11;target=/safe;category=systemd-system");
    require(result.classification == PersistenceChangeClass::ContentEquivalentRewrite,
            "same symlink target and security metadata is informational");

    result = rescue::assessPersistenceChange(
        symlink,
        "mode=777;uid=0;gid=0;size=12;mtime=11;target=/unsafe;category=systemd-system");
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "symlink target transition remains suspicious");

    result = rescue::assessPersistenceChange(original, symlink);
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "regular-to-symlink transition remains suspicious");

    result = rescue::assessPersistenceChange(
        original, regular("644", "0", "0", "100", "11", hashA, ";future_security=on"));
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "unknown future fingerprint fields fail closed");


    result = rescue::assessPersistenceChange(
        original,
        std::string("mode=644;uid=0;gid=0;size=100;mtime=11;sha256=") + hashA +
            ";category=systemd-system;uid=0");
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "duplicate fields fail closed");

    result = rescue::assessPersistenceChange(
        original, regular("888", "0", "0", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "invalid octal modes fail closed");

    result = rescue::assessPersistenceChange(
        original, regular("644", "4294967296", "0", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "out-of-range owners fail closed");

    result = rescue::assessPersistenceChange(
        original,
        std::string("mode=644;uid=0;gid=0;size=100;mtime=11;sha256=") + hashA +
            ";category=future-persistence-surface");
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "unknown future persistence categories fail closed");

    result = rescue::assessPersistenceChange(
        original, regular("644", "0", "0", "100", "11", hashA,
                          ";capability=xyz"));
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "malformed capability encodings fail closed");

    result = rescue::assessPersistenceChange(
        original,
        "mode=644;uid=0;gid=0;size=100;mtime=11;type=other;category=systemd-system");
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "unsupported file types fail closed");

    result = rescue::assessPersistenceChange(
        original,
        std::string("category=systemd-system;sha256=") + hashA +
            ";mtime=11;size=100;gid=0;uid=0;mode=644");
    require(result.classification == PersistenceChangeClass::ContentEquivalentRewrite,
            "equivalent known fields remain informational despite serialization order");

    result = rescue::assessPersistenceChange(
        original, regular("644", "0", "0", "100", "11", "unreadable"));
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "unavailable current hash never downgrades");

    result = rescue::assessPersistenceChange(
        "mode=644;uid=0;gid=0;size=100;mtime=10;category=systemd-system",
        regular("644", "0", "0", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::IncompleteComparison,
            "missing baseline content identity never downgrades");

    result = rescue::assessPersistenceChange(
        regular("4755", "0", "0", "100", "10", hashA, ";setuid=true"),
        regular("755", "0", "0", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "setuid and mode removal remains security relevant");

    result = rescue::assessPersistenceChange(
        regular("755", "0", "0", "100", "10", hashA, ";capability=0102"),
        regular("755", "0", "0", "100", "11", hashA));
    require(result.classification == PersistenceChangeClass::SecurityRelevantChange,
            "capability removal remains security relevant");

    std::cout << "Persistence semantic-classification tests passed.\n";
    return 0;
}
