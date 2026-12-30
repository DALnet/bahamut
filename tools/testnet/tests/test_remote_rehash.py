"""Remote rehash configuration errors are returned to the requesting oper."""

import os
import unittest

from ircclient import connect, hub_servers, leaf_servers, load_network


class RemoteRehashTest(unittest.TestCase):
    def test_remote_oper_receives_config_error(self):
        net = load_network()
        if not net.get("managed", True):
            self.skipTest("test needs direct access to locally managed ircd.conf files")

        run_dir = os.environ.get("TESTNET_DIR")
        target = leaf_servers(net)[0]
        conf = os.path.join(run_dir, target["name"], "ircd.conf")
        if not os.path.exists(conf):
            self.skipTest("target server config is not available locally")

        with open(conf, "a") as f:
            f.write("\ndefinitely_unknown_test_block { };\n")

        c = connect(hub_servers(net)[0])
        self.addCleanup(c.close)
        c.register()
        c.oper(net)
        c.send("REHASH %s CONF" % target["name"])

        line = c.expect(r"^:%s NOTICE %s :Rehashing server config file"
                        % (target["name"], c.nick))
        self.assertIn("Rehashing", line)
        line = c.expect(r"^:%s NOTICE %s :Conf Error: +Unknown block type"
                        % (target["name"], c.nick), timeout=20)
        self.assertIn("near line", line)
        c.expect(r"^:%s NOTICE %s :Rehash Aborted" % (target["name"], c.nick))


if __name__ == "__main__":
    unittest.main()
