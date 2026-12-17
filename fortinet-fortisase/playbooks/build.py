#!/usr/bin/env python3
"""Compile the playbook sources to playbooks/playbooks.json (FortiSOAR import envelope).

Three sources compile into one file, in this order:
  * sample.yaml   -- the connector's single-action sample playbooks
                    (decompiled from the 1.0.3 playbooks.json, step params moved
                    to the 1.0.4 label values)
  * workshop.yaml -- the Workshop FortiSASE collection, on the connector's
                    first-class operations where one is an exact equivalent
                    (the outbound-policy edit stays on generic_api_call)
  * playbooks.yaml -- the SOC use-case playbooks (block, disconnect, user
                    status, enrichment, scheduled vulnerability pull)

Compiles with the fsrpb CLI against the reference catalog copy in .cache/
(warm it with `fsrpb warmup --db fortinet-fortisase/.cache/fsr_reference.db`
from a FortiSOAR box, then `fsrpb provision fortinet-fortisase --db ...` so the
catalog knows the connector being built). A source that fails strict
compilation because the catalog is behind this connector is compiled with --lax
(a warning, and real typos also demote to warnings). Any other error stops the
build and playbooks.json is not written.

After compiling, the Sample collection is renamed to
"Sample - Fortinet FortiSASE - <info.json version>", every step of this
connector is pinned to that version and every configuration UUID is dropped
(config ""): a configuration UUID exists on one box only
(pyfsr.connector_live.pin_own_connector and strip_box_config_ids).

Usage: python3 playbooks/build.py [--db PATH]
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [
    ROOT / "playbooks" / "sample.yaml",
    ROOT / "playbooks" / "workshop.yaml",
    ROOT / "playbooks" / "playbooks.yaml",
]
JSON_OUT = ROOT / "playbooks" / "playbooks.json"
INFO = ROOT / "info.json"
# the catalog copy lives OUTSIDE the connector folder (repo-root .cache/) so it
# can never end up inside the packaged .tgz
DEFAULT_DB = ROOT.parent / ".cache" / "fsr_reference.db"
SAMPLE_PREFIX = "Sample - Fortinet FortiSASE"

# Messages that mean the catalog copy is behind the connector, not that the source is wrong.
STALE_CATALOG_MARKERS = ("unknown connector", "unknown operation", "[unknown_param]")


def fsrpb():
    exe = shutil.which("fsrpb")
    if not exe:
        sys.exit("fsrpb not on PATH (install fsr-playbook-framework into a venv and put it on PATH)")
    return exe


def compile_source(base, src, out):
    """Compile one YAML source to ``out``. Returns the error text on failure, None on success."""
    proc = subprocess.run(base + ["compile", str(src), "-o", str(out)], capture_output=True, text=True)
    if proc.returncode != 0 and any(m in (proc.stdout + proc.stderr) for m in STALE_CATALOG_MARKERS):
        sys.stderr.write(
            f"warning: the fsrpb catalog is behind this connector; compiling {src.name} with --lax, "
            "which also demotes real typos to warnings. Read every warning below.\n"
            "         fix: warm the reference catalog copy in .cache/ and provision the connector.\n"
        )
        proc = subprocess.run(base + ["compile", "--lax", str(src), "-o", str(out)],
                              capture_output=True, text=True)
    if proc.returncode != 0:
        return proc.stdout + proc.stderr
    if proc.stdout.strip():
        sys.stderr.write(proc.stdout)
    return None


def main(argv):
    try:
        from pyfsr.connector_live import pin_own_connector, strip_box_config_ids
    except ImportError:
        sys.exit("pyfsr with connector_live.pin_own_connector is required (install pyfsr from its main branch)")

    db = Path(argv[argv.index("--db") + 1]) if "--db" in argv else DEFAULT_DB
    if not db.exists():
        sys.exit("catalog copy missing: {0}\nwarm it: fsrpb warmup --db {0} --label <alias>, "
                 "then fsrpb provision fortinet-fortisase --db {0}".format(db))
    base = [fsrpb(), "--db", str(db)]

    info = json.loads(INFO.read_text())
    version = info["version"]

    collections = []
    with tempfile.TemporaryDirectory() as tmp:
        for src in SOURCES:
            out = Path(tmp) / (src.stem + ".json")
            error = compile_source(base, src, out)
            if error is not None:
                sys.stderr.write(error)
                sys.exit(f"compile failed for {src.name}; playbooks.json not written")
            collections.extend(json.loads(out.read_text()).get("data", []))

    for coll in collections:
        if str(coll.get("name", "")).startswith(SAMPLE_PREFIX):
            coll["name"] = f"{SAMPLE_PREFIX} - {version}"

    doc = {"data": collections}
    pinned = pin_own_connector(doc, info["name"], version)
    stripped = strip_box_config_ids(doc)
    JSON_OUT.write_text(json.dumps(doc, indent=2) + "\n")

    total = sum(len(c.get("workflows", [])) for c in collections)
    print(f"wrote {JSON_OUT} ({len(collections)} collections, {total} playbooks; "
          f"{pinned} steps pinned to {version}, {stripped} config ids stripped)")


if __name__ == "__main__":
    main(sys.argv[1:])
