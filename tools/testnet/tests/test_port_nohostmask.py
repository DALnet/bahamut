"""Port flag h suppresses automatic user mode +H on that listener."""

import unittest

from ircclient import Client, connect, leaf_servers, load_network


class PortNoHostmaskTest(unittest.TestCase):
    def user_modes(self, client):
        client.send("MODE " + client.nick)
        return client.expect(r" 221 ")

    def test_h_port_disables_automatic_hostmask_mode(self):
        net = load_network()
        leaf = leaf_servers(net)[0]
        port = leaf.get("nohostmask_port")
        if not port:
            self.skipTest("network manifest has no nohostmask test port")

        normal = connect(leaf)
        self.addCleanup(normal.close)
        normal.register()
        normal_modes = self.user_modes(normal)
        self.assertIn("H", normal_modes,
                      "control client did not get automatic +H: %r" % normal_modes)

        nohostmask = Client(port, host=leaf.get("host", "127.0.0.1"))
        self.addCleanup(nohostmask.close)
        nohostmask.register()
        modes = self.user_modes(nohostmask)
        self.assertNotIn("H", modes,
                         "h listener still applied automatic +H: %r" % modes)
        self.assertIn("i", modes)


if __name__ == "__main__":
    unittest.main()
