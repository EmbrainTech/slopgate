"""End-to-end verification of the 29-case reproducible adversarial benchmark."""
from __future__ import annotations

import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from slopgate.bench import run_benchmark


class TestAdversarialBenchmark(unittest.TestCase):
    def test_benchmark_100_percent_recall_and_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_bench_test_") as tmp:
            svg_file = Path(tmp) / "benchmark.svg"
            json_file = Path(tmp) / "benchmark.json"
            report = run_benchmark(svg_out=svg_file, json_out=json_file)

            self.assertGreaterEqual(report.total_cases, 24)
            self.assertGreaterEqual(report.clean_cases, 6)
            self.assertEqual(report.slopgate_caught, report.adversarial_cases)
            self.assertEqual(report.false_positives, 0)
            self.assertEqual(report.precision, 1.0)
            self.assertEqual(report.recall, 1.0)
            self.assertEqual(report.fpr, 0.0)

            svg_text = svg_file.read_text(encoding="utf-8")
            self.assertNotIn("<script", svg_text.lower())
            self.assertNotIn("<foreignobject", svg_text.lower())
            self.assertIn("prefers-color-scheme: dark", svg_text)
            ET.fromstring(svg_text)
            self.assertTrue(json_file.is_file())


if __name__ == "__main__":
    unittest.main()
