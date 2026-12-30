# Copyright (c) The slhdsa-c project authors
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT

"""Check ACVP reporting without downloading vectors or building xfips205."""

import io
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import acvp_client


class TestACVPReporting(unittest.TestCase):
    def run_client(self, results):
        with patch.object(sys, "argv", ["acvp_client.py", "-j1"]), \
             patch.object(acvp_client, "download_acvp_files", return_value=True), \
             patch.object(acvp_client, "slhdsa_load_keygen", return_value=[]), \
             patch.object(acvp_client, "slhdsa_load_siggen", return_value=[]), \
             patch.object(acvp_client, "slhdsa_load_sigver", return_value=results), \
             patch.object(acvp_client, "run_test", side_effect=results), \
             redirect_stdout(io.StringIO()) as output:
            status = acvp_client.main()
        return status, output.getvalue()

    def test_skipped_vector_is_not_a_pass(self):
        status, output = self.run_client([
            (0, "[PASS] sigVer [1]\n", ""),
            (0, "[SKIP] sigVer [2]\n", ""),
        ])
        self.assertEqual(status, 0)
        self.assertIn("[SKIP] sigVer [2]", output)
        self.assertIn("PASS: 1", output)
        self.assertIn("SKIP: 1", output)
        self.assertIn("FAIL: 0", output)
        self.assertNotIn("ALL GOOD!", output)

    def test_failure_keeps_diagnostics(self):
        status, output = self.run_client([
            (1, "[INFO] sigVer [3]: modified message\n[FAIL] sigVer [3]\n", ""),
            (1, "[PASS] sigVer [4]\n", "wrapper error"),
        ])
        self.assertEqual(status, 1)
        self.assertIn("[INFO] sigVer [3]: modified message", output)
        self.assertIn("[FAIL] sigVer [3]", output)
        self.assertIn("wrapper error", output)
        self.assertIn("PASS: 0", output)
        self.assertIn("FAIL: 2", output)


if __name__ == "__main__":
    unittest.main()
