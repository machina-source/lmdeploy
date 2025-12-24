import argparse
import dataclasses
import json
import os
import tempfile
import unittest
from dataclasses import dataclass

from lmdeploy.runtime_manifest import (build_runtime_metadata,
                                     sanitize_config, write_json_atomic)


@dataclass
class FakeConfig:
    api_key: str = "secret"
    visible: str = "visible"


class TestRuntimeManifest(unittest.TestCase):

    def test_sanitization(self):
        data = {
            "api_key": "s3cr3t",
            "normal": "value",
            "nested": {
                "password": "pass"
            },
            "url": "https://user:pass@example.com"
        }
        clean = sanitize_config(data)
        self.assertEqual(clean["api_key"], "REDACTED")
        self.assertEqual(clean["normal"], "value")
        self.assertEqual(clean["nested"]["password"], "REDACTED")
        self.assertEqual(clean["url"], "https://user:REDACTED@example.com")

    def test_build_metadata(self):
        args = argparse.Namespace(model_path="/tmp/model",
                                  emit_runtime_manifest="manifest.json",
                                  api_key="secret-key")
        backend_config = FakeConfig()

        meta = build_runtime_metadata(args, backend_config=backend_config)

        self.assertEqual(meta["schema_version"], "0.1")
        self.assertEqual(meta["producer"], "lmdeploy")
        self.assertIn("config", meta)
        self.assertIn("args", meta["config"])
        self.assertEqual(meta["config"]["args"]["api_key"], "REDACTED")
        self.assertEqual(meta["config"]["backend_config"]["api_key"],
                         "REDACTED")
        self.assertEqual(meta["config"]["backend_config"]["visible"],
                         "visible")
        self.assertTrue(meta["config"]["config_digest"])

    def test_atomic_write(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "manifest.json")
            data = {"foo": "bar"}
            write_json_atomic(path, data)

            with open(path) as f:
                loaded = json.load(f)
            self.assertEqual(loaded, data)

            # Check stable keys
            data2 = {"b": 1, "a": 2}
            write_json_atomic(path, data2)
            with open(path) as f:
                content = f.read()
            # Assert "a" comes before "b" (alphabetical sort)
            # Use dotall for multiline match
            self.assertRegex(content, r'(?s)"a": 2.*"b": 1')

    def test_digest_stability(self):
        args1 = argparse.Namespace(a=1, b=2)
        meta1 = build_runtime_metadata(args1)
        digest1 = meta1["config"]["config_digest"]

        args2 = argparse.Namespace(b=2, a=1)
        meta2 = build_runtime_metadata(args2)
        digest2 = meta2["config"]["config_digest"]

        self.assertEqual(digest1, digest2)


if __name__ == "__main__":
    unittest.main()
