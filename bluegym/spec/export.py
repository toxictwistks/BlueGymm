"""Regenerate the published JSON Schema: python -m bluegym.spec.export"""
import json
from pathlib import Path

from .scenario import Scenario


def schema() -> dict:
    s = Scenario.model_json_schema()
    s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    s["$id"] = "https://bluegym.example/schemas/scenario.v1.schema.json"
    return s


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[2] / "schemas" / "scenario.v1.schema.json"
    out.write_text(json.dumps(schema(), indent=1))
    print(f"wrote {out}")
