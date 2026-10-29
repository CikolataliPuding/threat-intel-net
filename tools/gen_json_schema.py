"""Generates JSON Schema files from the Pydantic contracts (Section 10, Section 29 contract tests).

    python tools/gen_json_schema.py           # (re)write shared/threatnet_shared/json_schema/
    python tools/gen_json_schema.py --check   # exit 1 if a file is missing or out of date

The files are committed; tests/contract/test_schemas.py fails when they drift from schemas.py.
Owner: Role 1.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from pydantic import BaseModel
from threatnet_shared.schemas import (
    Alert,
    BlockCommand,
    Decision,
    EnrichmentResult,
    Heartbeat,
    NormalizedEvent,
    RawEvent,
)

OUT_DIR = Path(__file__).resolve().parents[1] / "shared" / "threatnet_shared" / "json_schema"
DIALECT = "https://json-schema.org/draft/2020-12/schema"

# File name -> model. One file per message type that crosses a process boundary.
MODELS: dict[str, type[BaseModel]] = {
    "raw_event": RawEvent,
    "normalized_event": NormalizedEvent,
    "enrichment_result": EnrichmentResult,
    "decision": Decision,
    "block_command": BlockCommand,
    "heartbeat": Heartbeat,
    "alert": Alert,
}


def render(model: type[BaseModel]) -> str:
    schema = {"$schema": DIALECT, **model.model_json_schema(mode="validation")}
    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str]) -> int:
    check = "--check" in argv
    stale: list[str] = []
    for name, model in MODELS.items():
        path = OUT_DIR / f"{name}.schema.json"
        content = render(model)
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current == content:
            continue
        if check:
            stale.append(path.name)
        else:
            path.write_text(content, encoding="utf-8", newline="\n")
            sys.stdout.write(f"wrote {path.relative_to(OUT_DIR.parents[2])}\n")
    if stale:
        sys.stderr.write(
            f"out of date: {', '.join(stale)}; run `python tools/gen_json_schema.py`\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
