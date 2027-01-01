# Alpha7 implementation note

Alpha7 adds two trust improvements without importing a large orchestration framework:

1. persistence/package state becomes part of an operator-signed baseline schema;
2. connections can originate from a kernel multicast event source rather than only polling.

The design keeps explicit fallback and loss semantics. It intentionally does not claim that conntrack is eBPF, that dpkg MD5 is strong provenance, or that same-host monitoring proves a clean kernel.
