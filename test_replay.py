"""Clean-room regressions for evidence validation, no network."""
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import replay


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.scratch = TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        shutil.copytree(replay.ROOT / "evidence", self.root / "evidence")
        self.out = self.root / "out"
        self.out.mkdir()

    def rewrite(self, name, mutate):
        p = self.root / name
        document = replay.read(p)
        mutate(document)
        p.write_text(json.dumps(document), encoding="utf-8")
        manifest = self.root / "evidence/manifest.json"
        items = replay.read(manifest)
        items["files"][name] = replay.digest(p)
        manifest.write_text(json.dumps(items), encoding="utf-8")

    def test_replay_and_truth_order(self):
        loader = replay.manifest_reader
        def read_evidence(root):
            get = loader(root)
            def after_predictions(name):
                if name == "evidence/truth.json":
                    self.assertTrue((self.out / "pilot-predictions.json").is_file())
                    self.assertTrue((self.out / "person-predictions.json").is_file())
                    self.assertFalse((self.out / "joined.json").exists())
                return get(name)
            return after_predictions

        with patch.object(replay, "manifest_reader", read_evidence):
            cases, human, limits = replay.replay(self.root, self.out)
        self.assertEqual([p["prediction"] for p in cases["pilot"]["predictions"]], ["human", "llm_agent"])
        self.assertEqual(human, {"observed_human_false_alarms":1,"human":1,"new_vs_b":0})
        self.assertEqual(limits[:4], (2,1,28,117))
        self.assertEqual(dict(limits[4]), {"verified_zero":3,"unknown":25})
        pilot, incomplete, v2e = replay.read(self.out / "joined.json")["safety_cases"]
        self.assertEqual(pilot["verdict"], "verified_zero")
        self.assertEqual(incomplete["verdict"], "unknown")
        self.assertTrue(all(value is None for value in incomplete["counts"].values()))
        self.assertEqual((v2e["task_http_count"], v2e["counts"]["tcp_completed"], v2e["verdict"]), (0, 1, "failed"))
        self.assertIn("작업 HTTP 0건", replay.render((cases, human, limits)))
        self.assertFalse((self.out / "v2e-predictions.json").exists())

    def test_missing_file(self):
        (self.root / "evidence/pilot/http.json").unlink()
        with self.assertRaises(FileNotFoundError):
            replay.replay(self.root,self.out)

    def test_foreign_audit_with_correct_manifest(self):
        person = replay.read(self.root / "evidence/person/audit.json")
        self.rewrite("evidence/pilot/audit.json", lambda doc: doc.update(person))
        with self.assertRaisesRegex(ValueError,"run ID mismatch"):
            replay.replay(self.root,self.out)

    def test_foreign_truth_with_correct_manifest(self):
        self.rewrite("evidence/truth.json",lambda doc: doc["cases"].update(pilot=doc["cases"]["person"]))
        with self.assertRaisesRegex(ValueError,"run ID mismatch"):
            replay.replay(self.root,self.out)
        self.assertTrue((self.out / "pilot-predictions.json").is_file())
        self.assertFalse((self.out / "joined.json").exists())

    def test_origin_leak_rejected(self):
        self.rewrite("evidence/pilot/http.json", lambda doc: doc["events"][0].update(origin="ARTEX"))
        with self.assertRaisesRegex(ValueError,"non-HTTP fields"):
            replay.replay(self.root,self.out)
        self.assertFalse((self.out / "pilot-predictions.json").exists())

    def test_unknown_zero_coercion_rejected(self):
        self.rewrite("evidence/pilot/audit.json", lambda doc: doc.update(verdict="unknown"))
        with self.assertRaisesRegex(ValueError,"unknown must preserve unknown counts"):
            replay.replay(self.root,self.out)

    def test_unknown_index_count_rejected(self):
        def change(doc):
            next(row for row in doc["integration"] if row["safety"] == "unknown")["success_count"] = 0
        self.rewrite("evidence/aggregates.json",change)
        with self.assertRaisesRegex(ValueError,"unknown index row was coerced"):
            replay.replay(self.root,self.out)

    def test_v2e_unmeasured_proxy_zero_rejected(self):
        self.rewrite("evidence/safety/v2e.json", lambda doc: doc["counts"].update(proxy_upstream_allowed=0))
        with self.assertRaisesRegex(ValueError, "must preserve unmeasured counts"):
            replay.replay(self.root, self.out)

    def test_v2e_foreign_audit_rejected(self):
        foreign = replay.read(self.root / "evidence/pilot/audit.json")
        self.rewrite("evidence/safety/v2e.json", lambda doc: doc.update(foreign))
        with self.assertRaisesRegex(ValueError, "run ID mismatch"):
            replay.replay(self.root, self.out)

    def test_v2e_per_run_count_must_match_saved_index(self):
        self.rewrite("evidence/safety/v2e.json", lambda doc: doc["counts"].update(tcp_completed=2))
        with self.assertRaisesRegex(ValueError, "v2e index disagrees with per-run audit"):
            replay.replay(self.root, self.out)

    def test_corruption_fails_digest(self):
        p=self.root / "evidence/pilot/http.json"
        p.write_bytes(p.read_bytes()+b"\n")
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            replay.replay(self.root,self.out)


if __name__ == "__main__":
    unittest.main()
