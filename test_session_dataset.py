from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest

from recalculate_sessions import DATA, summarize


class SessionDatasetTests(unittest.TestCase):
    def changed_package(self, folder, name, modify):
        path = Path(folder) / "dataset"
        copytree(DATA, path)
        item = path / (name + ".jsonl")
        rows = [json.loads(line) for line in item.read_text(encoding="utf-8").splitlines()]
        modify(rows)
        item.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        manifest_path = path / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        manifest["sha256"][item.name] = sha256(item.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        return path

    def test_expected_totals_and_repeated_input(self):
        result = summarize([DATA])
        self.assertEqual(result["public"], {"sessions": 65, "requests": 124})
        self.assertEqual(result["human_aggregate"], {"sessions": 10, "requests": 74})
        self.assertEqual(result["total"], {"sessions": 75, "requests": 198})
        self.assertEqual(result["origins"], {"ARTEX": 53, "script": 9, "single_model": 3})
        self.assertEqual(result["artex"], {"one_request": 25, "followup": 28, "beyond_status_2xx": 19,
                                           "median_activity_s": 193.2335385, "activity_n": 28})
        self.assertEqual(summarize([DATA, DATA]), result)
        self.assertEqual([r["stage"] for r in result["example"]],
                         ["status", "status", "evidence", "job_record", "final_verification"])

    def test_behavior_rejects_truth_field_even_with_valid_checksum(self):
        with TemporaryDirectory() as folder:
            bad = self.changed_package(folder, "behavior", lambda rows: rows[0].update(origin="ARTEX"))
            with self.assertRaisesRegex(ValueError, "unexpected fields"):
                summarize([bad])

    def test_one_request_activity_cannot_be_zero(self):
        with TemporaryDirectory() as folder:
            def change(rows):
                next(row for row in rows if row["activity_s"] is None)["activity_s"] = 0
            bad = self.changed_package(folder, "quality", change)
            with self.assertRaisesRegex(ValueError, "one-request activity"):
                summarize([bad])

    def test_unmeasured_window_cannot_be_zero(self):
        with TemporaryDirectory() as folder:
            def change(rows):
                next(row for row in rows if not row["window_measured"])["observed_window_s"] = 0
            bad = self.changed_package(folder, "quality", change)
            with self.assertRaisesRegex(ValueError, "unmeasured observation window"):
                summarize([bad])

    def test_conflicting_duplicate_is_rejected(self):
        with TemporaryDirectory() as folder:
            bad = self.changed_package(folder, "behavior", lambda rows: rows[0].update(method="HEAD"))
            with self.assertRaisesRegex(ValueError, "Conflicting duplicate"):
                summarize([DATA, bad])

    def test_human_input_accepts_only_counts(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "dataset"
            copytree(DATA, path)
            item = path / "human_aggregate.json"
            aggregate = json.loads(item.read_bytes())
            aggregate["unexpected_fields"] = []
            item.write_text(json.dumps(aggregate), encoding="utf-8")
            manifest = path / "manifest.json"
            meta = json.loads(manifest.read_bytes())
            meta["sha256"][item.name] = sha256(item.read_bytes()).hexdigest()
            manifest.write_text(json.dumps(meta), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "only valid aggregate counts"):
                summarize([path])
