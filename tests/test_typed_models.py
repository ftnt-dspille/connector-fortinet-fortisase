"""Every operation has a typed model, and the recorded FortiSASE answers fit the output models."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("pydantic")
from pydantic import TypeAdapter

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "fortinet-fortisase"
INFO = json.loads((PACKAGE / "info.json").read_text())

# Loaded by path: importing the package would need the FortiSOAR runtime.
_spec = importlib.util.spec_from_file_location("fortisase_typed_models", PACKAGE / "typed" / "models.py")
models = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = models
_spec.loader.exec_module(models)

OPERATIONS = [o["operation"] for o in INFO["operations"]]


def test_every_operation_has_a_model():
    assert sorted(models.OPERATION_MODELS) == sorted(OPERATIONS)


@pytest.mark.parametrize("op", OPERATIONS)
def test_input_model_covers_the_parameters(op):
    declared = {p["name"] for o in INFO["operations"] if o["operation"] == op for p in o.get("parameters") or []}
    fields = models.OPERATION_MODELS[op][0].model_fields
    assert declared <= {f.alias or name for name, f in fields.items()}


def _recorded_reads():
    for f in sorted((ROOT / "tests" / "mockpack" / "mappings").glob("*.json")):
        doc = json.loads(f.read_text())
        meta = doc["metadata"]["mockpack"]
        op = meta["operation"]
        # For a read, the operation returns the last call's body as it is.
        if not (op.startswith("get_") and not op.endswith("_options")) or meta.get("kind") != "success":
            continue
        if meta.get("auth") is False or "/oauth/" in doc["request"].get("urlPath", ""):
            continue
        body = doc["response"].get("jsonBody")
        if body is not None:
            yield pytest.param(op, body, id=f.stem)


@pytest.mark.parametrize("op, body", list(_recorded_reads()))
def test_recorded_answer_fits_the_output_model(op, body):
    TypeAdapter(models.OPERATION_MODELS[op][1]).validate_python(body)
