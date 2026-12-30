"""IP bans on TLS client ports are delivered after the TLS handshake."""

import unittest

from ircclient import connect, leaf_servers, load_network


class SslBanTest(unittest.TestCase):
    def test_tls_client_receives_ban_over_tls(self):
        net = load_network()
        if not net.get("managed", True):
            self.skipTest("loopback source-address ban test requires a local network")
        leaf = leaf_servers(net)[0]
        if not leaf.get("tls_port"):
            self.skipTest("network manifest has no TLS client port")

        oper = connect(leaf)
        self.addCleanup(oper.close)
        oper.register()
        oper.oper(net)
        oper.send("KLINE 1 *@127.0.0.2 :tls ban delivery test")
        oper.sync()

        banned = connect(leaf, tls=True, source_host="127.0.0.2")
        self.addCleanup(banned.close)
        line = banned.expect(r" 465 ", timeout=20)
        self.assertIn("K-banned", line)
        self.assertTrue(any("You are banned" in l for l in banned.seen),
                        "ban notice was not delivered over TLS: %r" % banned.seen)


if __name__ == "__main__":
    unittest.main()
