"""JSON CLI 的端到端测试。"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "handlecompart", *args],
        capture_output=True, text=True, cwd=ROOT)


class CliTests(unittest.TestCase):
    def test_audit_reorder_sample(self):
        proc = run_cli("audit", str(SAMPLES / "reorder_violation.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["violation_count"], 1)
        c = out["constraints"][0]
        self.assertEqual(c["id"], "no-rw-in-viewer")
        self.assertTrue(c["violated"])
        self.assertEqual(c["prefix"], ["t1", "t2"])
        self.assertEqual(c["length"], 2)
        self.assertEqual(c["provenances"], ["h1", "h2"])

    def test_audit_reference_flag_agrees(self):
        proc = run_cli("audit", str(SAMPLES / "reorder_violation.json"),
                       "--reference")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["constraints"][0]["prefix"], ["t1", "t2"])

    def test_audit_pass_permit_sample(self):
        proc = run_cli("audit", str(SAMPLES / "pass_permit.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        c = out["constraints"][0]
        self.assertEqual(c["prefix"], ["t1", "t2"])
        self.assertEqual(c["provenances"], ["h1"])

    def test_audit_rebuild_sample_clean(self):
        proc = run_cli("audit", str(SAMPLES / "rebuild.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["violation_count"], 0)
        self.assertFalse(out["constraints"][0]["violated"])

    def test_patch_reorder_sample(self):
        proc = run_cli("patch", str(SAMPLES / "reorder_violation.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["base"]["valid_ordering_exists"])
        self.assertEqual(out["patch"],
                         {"solvable": True, "cost": 2, "edges": ["e1"]})
        self.assertEqual(out["patched"],
                         {"valid_ordering_exists": True, "violation_count": 0})

    def test_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "out.json"
            proc = run_cli("audit", str(SAMPLES / "rebuild.json"),
                           "--out", str(out_path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(out["status"], "ok")

    def test_missing_input_file(self):
        proc = run_cli("audit", str(SAMPLES / "nonexistent.json"))
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["status"], "error")

    def test_invalid_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"rights": []}), encoding="utf-8")
            proc = run_cli("audit", str(bad))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(json.loads(proc.stdout)["status"], "error")

    def test_no_valid_ordering_status(self):
        data = {
            "rights": ["read"],
            "objects": ["docA"],
            "compartments": ["c1"],
            "processes": [{"name": "p1", "compartment": "c1"}],
            "open_rules": [],
            "transactions": [
                {"id": "t1", "operations": [
                    {"op": "open", "process": "p1", "object": "docA",
                     "rights": ["read"], "handle": "h1"}]},
            ],
            "constraints": [{"id": "c", "compartment": "c1",
                             "object": "docA", "rights": ["read"]}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "in.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            proc = run_cli("audit", str(path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["status"], "no_valid_ordering")
            self.assertFalse(out["valid_ordering_exists"])
            proc = run_cli("patch", str(path))
            out = json.loads(proc.stdout)
            self.assertFalse(out["patch"]["solvable"])


if __name__ == "__main__":
    unittest.main()
