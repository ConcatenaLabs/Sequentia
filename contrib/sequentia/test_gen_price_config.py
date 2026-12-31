#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The price server publishes rates without collecting node RPC logins."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


GENERATOR = Path(__file__).resolve().with_name("gen-price-config.py")


class PriceConfigCredentialsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def generate(self, *args):
        result = subprocess.run(
            [sys.executable, str(GENERATOR), "--out", "config.json", *args],
            cwd=self.root, capture_output=True, text=True, check=True)
        output = (self.root / "config.json").read_text(encoding="utf8")
        self.assertNotIn("fixture-secret", output + result.stdout + result.stderr)
        cfg = json.loads(output)
        self.assertNotIn("node_rpc", cfg)
        self.assertNotIn("node_rpcs", cfg)
        return cfg

    def test_no_node_files_required(self):
        self.assertIn("registry_url", self.generate())

    def test_cookie_does_not_change_config(self):
        baseline = self.generate()
        (self.root / ".cookie").write_text("__cookie__:fixture-secret\n", encoding="utf8")
        self.assertEqual(self.generate("--force"), baseline)

    def test_node_config_does_not_change_config(self):
        baseline = self.generate()
        (self.root / "sequentia.conf").write_text(
            "rpcuser=committee\nrpcpassword=fixture-secret\n", encoding="utf8")
        self.assertEqual(self.generate("--force"), baseline)

    def test_legacy_example_drops_node_logins(self):
        login = {"user": "committee", "password": "fixture-secret"}
        example = {"node_rpc": login, "node_rpcs": [login], "ui": {"port": 8765}}
        (self.root / "legacy.json").write_text(json.dumps(example), encoding="utf8")
        self.assertEqual(self.generate("--example", "legacy.json")["ui"], example["ui"])


if __name__ == "__main__":
    unittest.main()
