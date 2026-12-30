"""Listener ipmask updates take effect on an active port after rehash."""

import os
import unittest

from ircclient import connect, leaf_servers, load_network


class PortRehashTest(unittest.TestCase):
    def test_active_listener_applies_new_cidr_restriction(self):
        net = load_network()
        if not net.get("managed", True):
            self.skipTest("test needs direct access to locally managed ircd.conf files")

        leaf = leaf_servers(net)[0]
        run_dir = os.environ.get("TESTNET_DIR")
        conf = os.path.join(run_dir, leaf["name"], "ircd.conf")
        if not os.path.exists(conf):
            self.skipTest("target server config is not available locally")

        control = connect(leaf)
        self.addCleanup(control.close)
        control.register()
        control.oper(net)

        with open(conf) as f:
            text = f.read()
        original = "port { port %d; bind 127.0.0.1; flags i; };" % leaf["port"]
        restricted = ("port { port %d; bind 127.0.0.1; ipmask 127.0.0.1/32; flags i; };"
                      % leaf["port"])
        self.assertIn(original, text)
        with open(conf, "w") as f:
            f.write(text.replace(original, restricted, 1))

        control.send("REHASH CONF")
        control.sync()

        allowed = connect(leaf)
        self.addCleanup(allowed.close)
        allowed.register()

        denied = connect(leaf, source_host="127.0.0.2")
        self.addCleanup(denied.close)
        with self.assertRaises((AssertionError, ConnectionError, OSError)):
            denied.register()


if __name__ == "__main__":
    unittest.main()
