"""Writes the plain OpenAPI specification Horkos ingests. Run: python -m demo_api.export_spec"""
import json
import os
from pathlib import Path

from demo_api.app import create_app

if __name__ == "__main__":
    os.environ["DEMO_TEST_ENDPOINTS"] = "1"
    spec = create_app(public_key=b"unused", hmac_key=b"unused").openapi()
    Path("specs/demo-openapi.json").write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8", newline="\n")
