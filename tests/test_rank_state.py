import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from mail_top5 import make_message
from prune_state import prune
from rank_data import HEADER, read_rows, write_rows
from rank_state import collect_shards, load_publication, publish, relay_id, status_path

A = "turn://relay-a.example:3478"
B = "turn://relay-b.example:3478"
C = "turn://relay-c.example:3478"
START = datetime(2026, 1, 1, 0, tzinfo=timezone.utc)


def result(uri, verdict="正常", speed="1.0"):
    row = [""] * len(HEADER)
    row[0] = uri
    row[1] = "192.0.2.10" if verdict == "正常" else verdict
    row[6] = speed if verdict == "正常" else ""
    row[-1] = verdict
    return row


class PipelineTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.shards = self.root / "shards"
        self.inventory = self.root / "candidates.txt"
        self.input = self.root / "incremental.txt"
        self.rank = self.root / "rank.csv"
        self.latest = self.root / "rank-latest.csv"
        self.failures = self.root / "failed_days.json"
        self.report = self.root / "report.html"
        self.inventory.write_text(f"{A}\n{B}\n", encoding="utf-8")

    def shard(self, index, rows):
        write_rows(self.shards / f"rank-{index}.csv", rows)

    def publish(self, at=START, *, full=True):
        publish(self.shards, self.rank, self.latest,
                self.inventory if full else self.input, self.inventory, 2, full=full, now=at)

    def prune(self, day, run_id=""):
        prune(self.inventory, self.rank, self.failures, self.report, date.fromisoformat(day), run_id)

    def test_missing_shard_does_not_replace_existing_ranking(self):
        write_rows(self.latest, [result(A), result(B)])
        before = self.latest.read_bytes()
        self.shard(0, [result(A)])
        with self.assertRaisesRegex(ValueError, r"missing=\['rank-1.csv'\]"):
            self.publish()
        self.assertEqual(self.latest.read_bytes(), before)
        self.assertFalse(status_path(self.latest).exists())
        self.assertFalse(self.rank.exists())

    def test_wrong_candidate_duplicate_and_invalid_speed_are_rejected(self):
        self.shard(0, [result(A)])
        for rows, message in (([result(A)], "does not cover"), ([result(B), result(B)], "does not cover"),
                              ([result(B, speed="nan")], "invalid bandwidth")):
            with self.subTest(message=message):
                self.shard(1, rows)
                with self.assertRaisesRegex(ValueError, message):
                    self.publish()
        self.assertFalse(self.latest.exists())

    def test_expected_empty_shards_are_valid_even_when_the_inventory_is_empty(self):
        self.inventory.write_text("# empty\n", encoding="utf-8")
        self.shard(0, [])
        self.shard(1, [])
        write_rows(self.latest, [result(A)])
        self.publish()
        self.assertEqual(read_rows(self.rank), [])
        self.assertEqual(read_rows(self.latest), [])
        self.assertTrue(status_path(self.latest).exists())

    def test_system_wide_inconclusive_sweep_keeps_previous_snapshot(self):
        write_rows(self.latest, [result(A)])
        self.shard(0, [result(A, "缺测")])
        self.shard(1, [result(B, "缺测")])
        with self.assertRaisesRegex(ValueError, "every candidate is inconclusive"):
            self.publish()
        self.assertEqual(read_rows(self.latest), [result(A)])

    def test_incremental_retest_removes_old_ranked_result_and_keeps_success_time(self):
        self.shard(0, [result(A)])
        self.shard(1, [result(B)])
        self.publish()
        later = START + timedelta(hours=1)
        self.input.write_text(A, encoding="utf-8")
        self.shard(0, [result(A, "缺测")])
        self.shard(1, [])
        self.publish(later, full=False)
        self.assertEqual(read_rows(self.latest), [result(B)])
        self.assertEqual(read_rows(self.rank), [result(A, "缺测")])
        observations, when = load_publication(self.latest)
        self.assertEqual(when, later)
        self.assertEqual(observations[relay_id(A)], {
            "source": "inventory", "verdict": "缺测", "checked_at": "2026-01-01T01:00:00Z",
            "last_success_at": "2026-01-01T00:00:00Z",
        })
        with self.assertRaisesRegex(ValueError, "not newer"):
            self.publish(START, full=False)

    def test_only_incremental_candidates_survive_full_sweep_until_expiry(self):
        self.input.write_text(C, encoding="utf-8")
        self.shard(0, [result(C)])
        self.shard(1, [])
        self.publish(full=False)
        self.shard(0, [result(A)])
        self.shard(1, [result(B)])
        self.publish(START + timedelta(hours=24))
        self.assertEqual([row[0] for row in read_rows(self.latest)], [A, B, C])
        self.assertNotIn(C, self.inventory.read_text(encoding="utf-8"))
        self.publish(START + timedelta(hours=48))
        self.assertEqual([row[0] for row in read_rows(self.latest)], [A, B])
        self.assertNotIn(relay_id(C), load_publication(self.latest)[0])

    def test_purity_uses_the_same_exit_and_expires_from_original_sample(self):
        first = result(A)
        first[7:11] = ["0", "纯净", "否", "是"]
        self.shard(0, [first])
        self.shard(1, [result(B)])
        self.publish()
        self.assertEqual(read_rows(self.latest)[1][7:11], first[7:11])

        second = result(A)
        second[7:11] = ["NA", "未取到", "是", "未取到"]
        different = result(B)
        different[1] = "192.0.2.11"
        self.shard(0, [second])
        self.shard(1, [different])
        next_round = START + timedelta(hours=24)
        self.publish(next_round)
        rows = read_rows(self.latest)
        self.assertEqual(rows[0][7:11], ["0", "纯净", "是", "是"])
        self.assertEqual(rows[1][7:11], ["", "", "", ""])
        self.assertEqual(read_rows(self.rank)[0], rows[0])
        latest, _ = load_publication(self.latest)
        self.assertEqual(latest[relay_id(A)]["purity_observed_at"], {
            "fraud_score": "2026-01-01T00:00:00Z", "native": "2026-01-01T00:00:00Z",
        })

        self.publish(START + timedelta(hours=48))
        self.assertEqual(read_rows(self.latest)[0][7:11], second[7:11])
        latest, _ = load_publication(self.latest)
        self.assertNotIn("purity_observed_at", latest[relay_id(A)])

    def test_pruning_requires_three_consecutive_dates_and_ignores_inconclusive_rows(self):
        write_rows(self.rank, [result(A, "需要账密"), result(B)])
        self.failures.write_text(json.dumps({A: 2}), encoding="utf-8")
        self.prune("2026-01-01", "first")
        self.prune("2026-01-01", "rerun")
        self.prune("2026-01-02", "rerun")
        self.assertEqual(json.loads(self.failures.read_text())[A]["days"], 1)
        write_rows(self.rank, [result(A, "缺测"), result(B)])
        self.prune("2026-01-02", "missing")
        write_rows(self.rank, [result(A, "大陆判定"), result(B)])
        self.prune("2026-01-03", "third")
        self.prune("2026-01-04", "fourth")
        self.assertIn(A, self.inventory.read_text(encoding="utf-8"))
        self.prune("2026-01-05", "fifth")
        self.assertEqual(self.inventory.read_text(encoding="utf-8"), B + "\n")
        self.assertEqual(json.loads(self.failures.read_text()), {})

    def test_pruning_refuses_partial_results_and_corrupt_state(self):
        before = self.inventory.read_bytes()
        write_rows(self.rank, [result(A, "不通")])
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.prune("2026-01-01")
        write_rows(self.rank, [result(A, "不通"), result(B)])
        self.failures.write_text("{", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.prune("2026-01-01")
        self.assertEqual(self.inventory.read_bytes(), before)
        self.assertEqual(self.failures.read_text(), "{")

    def test_mail_excludes_invalid_samples_and_uses_escaped_display(self):
        good = result(A)
        good[14] = "<sample & example>"
        write_rows(self.rank, [good, result(B, "缺测"), result(C, speed="0")])
        msg = make_message(self.rank, self.report, "sender@example.com", "recipient@example.com")
        self.assertIn("Top1", msg["Subject"])
        html = msg.get_body(preferencelist=("html",)).get_content()
        self.assertIn("&lt;sample &amp; example&gt;", html)
        self.assertNotIn(B, html)
        self.assertEqual(next(msg.iter_attachments()).get_payload(decode=True), self.rank.read_bytes())


if __name__ == "__main__":
    unittest.main()
