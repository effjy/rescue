#!/usr/bin/env python3
"""Embed the authoritative Rescue default configuration as a C++ header."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: embed_default_config.py INPUT OUTPUT", file=sys.stderr)
        return 2

    source = Path(sys.argv[1])
    output = Path(sys.argv[2])
    data = source.read_text(encoding="utf-8")
    if not data.endswith("\n"):
        raise RuntimeError(f"{source} must end with a newline")

    body = "".join(f"    {json.dumps(line)}\n" for line in data.splitlines(keepends=True))
    rendered = (
        "#pragma once\n\n"
        "namespace rescue::generated {\n\n"
        "inline constexpr char kDefaultConfigText[] =\n"
        f"{body}"
        "    ;\n\n"
        "} // namespace rescue::generated\n"
    )

    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
