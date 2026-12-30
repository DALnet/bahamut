"""Config parsing: removed connect flags are rejected."""

import os
import subprocess
import tempfile
import unittest

from ircclient import DEFAULT_RUN_DIR, load_network


class ConfTest(unittest.TestCase):
    def test_connect_flag_e_is_an_error(self):
        net = load_network()
        if not net.get("managed", True) or not net.get("ircd"):
            self.skipTest("test needs a locally managed ircd binary and config")
        run_dir = os.environ.get("TESTNET_DIR", DEFAULT_RUN_DIR)
        with open(os.path.join(run_dir, net["servers"][1]["name"],
                               "ircd.conf")) as f:
            conf = f.read()
        self.assertIn("flags HZ;", conf)
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ircd.conf"), "w") as f:
                f.write(conf.replace("flags HZ;", "flags HEZ;"))
            out = subprocess.run([net["ircd"], "-t"], cwd=d,
                                 stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT,
                                 timeout=10).stdout.decode()
        self.assertIn("Flag E (DKEY) is no longer supported", out)
        self.assertIn("Server not started", out)
