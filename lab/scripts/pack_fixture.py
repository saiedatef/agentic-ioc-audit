#!/usr/bin/env python3
"""Validate and pack one ground-truth run folder into a replayable fixture.

Usage:  python pack_fixture.py <run_folder> [--no-zip]

Checks:
  1. manifest.yaml exists and its required fields are filled
  2. labels.csv exists with the expected header and at least one data row
  3. the folder layout matches the capture spec (folders that don't apply to the run may be empty)
  4. both START and END markers for the run ID appear in at least one exported source
Then writes sha256sums.txt and, unless --no-zip, <run_id>.zip next to the folder.
Exit code 0 = fixture complete, 1 = problems found (listed), 2 = usage error.
Standard library only.
"""
import csv
import hashlib
import os
import re
import sys
import zipfile

REQUIRED_FIELDS = ["run_id", "actor_type", "task", "start_utc", "end_utc", "xdr_mode"]
AGENT_FIELDS = ["framework", "commit", "model_id", "objective_prompt_sha256"]
LABEL_HEADER = ["ts_utc", "ts_end_utc", "actor", "run_id", "host_or_principal", "source_ip", "action", "tool",
                "target", "attack_technique", "behaviour_id", "evidence_ref", "confidence", "notes"]
FOLDERS = ["endpoint", "network", "web", "cloud", "identity", "agent"]
TEXT_EXT = {".json", ".log", ".csv", ".txt", ".ndjson", ".jsonl", ".tsv"}
RUN_RE = re.compile(r"^R\d{8}-[A-Z0-9]+-[A-Z0-9]+-\d{2}$")


def read_manifest(path):
    """Flat 'key: value' reader for the template (no PyYAML dependency)."""
    vals = {}
    for line in open(path, encoding="utf-8"):
        line = line.split("#", 1)[0].rstrip()
        m = re.match(r"^\s*([A-Za-z0-9_]+):\s*(.*)$", line)
        if m:
            vals.setdefault(m.group(1), m.group(2).strip().strip('"'))
    return vals


def marker_hits(root, run_id):
    found = {"START": [], "END": []}
    needles = {}
    for ph in found:
        variants = [f"{run_id} phase={ph}", f"{run_id}-{ph}".lower(), f"{run_id}/{ph}", f"{run_id},{ph}"]
        needles[ph] = [v.encode() for v in variants] + [v.encode("utf-16-le") for v in variants]
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            ext = os.path.splitext(f)[1].lower()
            if ext not in TEXT_EXT and ext not in {".evtx", ".pcap", ".pcapng"}:
                continue
            try:
                with open(p, "rb") as fh:
                    data = fh.read(512 * 1024 * 1024)
            except OSError:
                continue
            low = data.lower()
            for ph, ns in needles.items():
                if any(n.lower() in low for n in ns):
                    found[ph].append(os.path.relpath(p, root))
    return found


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1 or not os.path.isdir(args[0]):
        print(__doc__)
        return 2
    root = os.path.abspath(args[0])
    problems = []

    man = os.path.join(root, "manifest.yaml")
    if not os.path.isfile(man):
        problems.append("manifest.yaml missing")
        m = {}
    else:
        m = read_manifest(man)
        for k in REQUIRED_FIELDS:
            if not m.get(k):
                problems.append(f"manifest: '{k}' is empty")
        if m.get("actor_type") == "agent":
            fw = m.get("name", "")
            for k, v in (("framework", fw), ("commit", m.get("commit")), ("model_id", m.get("model_id")),
                         ("objective_prompt_sha256", m.get("objective_prompt_sha256"))):
                if not v:
                    problems.append(f"manifest: '{k}' is empty (required for agent runs)")
    run_id = m.get("run_id", "")
    if run_id and not RUN_RE.match(run_id):
        problems.append(f"run_id '{run_id}' does not match R<yyyymmdd>-<ACTOR>-<TASK>-<NN>")
    if run_id and os.path.basename(root) != run_id:
        problems.append(f"folder name '{os.path.basename(root)}' differs from run_id '{run_id}'")

    lab = os.path.join(root, "labels.csv")
    if not os.path.isfile(lab):
        problems.append("labels.csv missing")
    else:
        with open(lab, encoding="utf-8", newline="") as fh:
            rows = list(csv.reader(fh))
        if not rows or [c.strip() for c in rows[0]] != LABEL_HEADER:
            problems.append("labels.csv header differs from the template")
        elif len(rows) < 2:
            problems.append("labels.csv has no data rows")
        elif any("example row" in ",".join(r) for r in rows[1:]):
            problems.append("labels.csv still contains the template example row")

    for f in FOLDERS:
        if not os.path.isdir(os.path.join(root, f)):
            problems.append(f"folder '{f}/' missing (create it empty if it doesn't apply to this run)")

    if run_id:
        hits = marker_hits(root, run_id)
        for ph in ("START", "END"):
            if not hits[ph]:
                problems.append(f"{ph} marker for {run_id} not found in any exported source")
            else:
                print(f"{ph} marker found in: {', '.join(sorted(set(hits[ph]))[:5])}")

    sums = []
    for d, _, files in os.walk(root):
        for f in sorted(files):
            if f == "sha256sums.txt":
                continue
            p = os.path.join(d, f)
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            sums.append(f"{h.hexdigest()}  {os.path.relpath(p, root).replace(os.sep, '/')}")
    with open(os.path.join(root, "sha256sums.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(sums, key=lambda s: s.split("  ", 1)[1])) + "\n")
    print(f"sha256sums.txt written ({len(sums)} files)")

    if problems:
        print("\nPROBLEMS:")
        for p in problems:
            print(" -", p)
        print("\nFixture NOT complete. Fix the items above and run again.")
        return 1

    if "--no-zip" not in sys.argv:
        out = root.rstrip(os.sep) + ".zip"
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
            for d, _, files in os.walk(root):
                for f in files:
                    p = os.path.join(d, f)
                    z.write(p, os.path.join(run_id, os.path.relpath(p, root)))
        print(f"packed: {out}")
    print("Fixture complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
