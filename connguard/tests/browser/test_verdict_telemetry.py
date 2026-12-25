"""scripts/verdict_telemetry.py, the calibration reader of `me_verdict` lines.
Needs no browser: runs the script's self-test, which parses the features
`web_service::tests::verdict_features_round_server_measurements` pins.
Run: python3 -m unittest discover -s tests/browser
"""

import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "..", "scripts", "verdict_telemetry.py")


class VerdictTelemetry(unittest.TestCase):
    def test_self_test_passes(self):
        run = subprocess.run(
            [sys.executable, "-I", SCRIPT, "--self-test"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("self-test: ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
