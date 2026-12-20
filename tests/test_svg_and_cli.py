"""Unit tests for Camo-safe SVG generation and CLI subcommands."""
from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from slopgate.cli import main as cli_main
from slopgate.scanner import scan_paths
from slopgate.svg_card import render_scan_svg


class TestSvgAndCli(unittest.TestCase):
    def test_camo_safe_adaptive_svg_xml_validity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_svg_") as tmp:
            p = Path(tmp) / "ok.py"
            p.write_text("def square(x: int) -> int:\n    return x * x\n", encoding="utf-8")
            report = scan_paths([Path(tmp)], strict=True)
            svg = render_scan_svg(report.summary)

            self.assertNotIn("<script", svg.lower())
            self.assertNotIn("<foreignobject", svg.lower())
            self.assertIn("prefers-color-scheme: dark", svg)
            root = ET.fromstring(svg)
            self.assertTrue(root.tag.endswith("svg"))

    def test_cli_scan_json_proof_and_svg_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg_cli_") as tmp:
            root = Path(tmp)
            src_file = root / "clean.py"
            src_file.write_text("def triple(n: int) -> int:\n    return n * 3\n", encoding="utf-8")
            proof_path = root / "out" / "proof.json"
            svg_path = root / "out" / "card.svg"

            rc = cli_main([
                "scan",
                str(src_file),
                "--strict",
                "--proof",
                str(proof_path),
                "--svg",
                str(svg_path),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(proof_path.is_file())
            self.assertTrue(svg_path.is_file())

            proof = json.loads(proof_path.read_text(encoding="utf-8"))
            self.assertEqual(proof["verdict"], "PASS")
            self.assertEqual(proof["grade"], "A+")
            self.assertEqual(len(proof["source_tree_sha256"]), 64)
            self.assertEqual(len(proof["proof_sha256"]), 64)

            bad_file = root / "bad.py"
            bad_file.write_text("def noop():\n    pass\n", encoding="utf-8")
            rc_bad = cli_main(["scan", str(bad_file), "--strict"])
            self.assertEqual(rc_bad, 1)


if __name__ == "__main__":
    unittest.main()
