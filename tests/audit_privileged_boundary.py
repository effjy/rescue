#!/usr/bin/env python3
"""Fail when active collector code introduces shell/external process execution."""
from pathlib import Path
import re
import sys

roots = [Path("src/collector_main.cpp"), Path("src/collector_protocol.cpp"), Path("src/process_events.cpp"), Path("src/network_events.cpp"), Path("src/collectors")]
patterns = {
    r"\bpopen\s*\(": "popen",
    r"\bsystem\s*\(": "system",
    r"\bposix_spawn\w*\s*\(": "posix_spawn",
    r"\bexec(?:v|ve|vp|vpe|l|le|lp|lpe)\s*\(": "exec",
    r"\bfork\s*\(": "fork",
    r"/bin/(?:ba)?sh\b": "shell path",
}
violations = []
for root in roots:
    paths = [root] if root.is_file() else sorted(root.rglob("*.cpp"))
    for path in paths:
        text = path.read_text(errors="replace")
        for pattern, label in patterns.items():
            for match in re.finditer(pattern, text):
                line = text.count("\n", 0, match.start()) + 1
                violations.append(f"{path}:{line}: prohibited {label}")
if violations:
    print("Privileged boundary audit failed:")
    print("\n".join(violations))
    sys.exit(1)
print("Privileged boundary audit passed: no shell or external-process execution in collector code.")
