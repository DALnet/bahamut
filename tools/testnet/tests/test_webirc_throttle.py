"""WEBIRC gateway throttling and end-user IP propagation."""

import unittest

from ircclient import connect, leaf_servers, load_network


class WebircThrottleTest(unittest.TestCase):
    def webirc_client(self, server, password, ip, suffix):
        c = connect(server)
        host = "u%s.webirc.test" % suffix
        c.send("WEBIRC %s cgiirc %s %s" % (password, host, ip))
        c.expect(r"CGI:IRC host/IP set to")
        c.register()
        self.addCleanup(c.close)
        return c

    def test_gateway_is_exempt_but_end_user_ip_is_throttled(self):
        net = load_network()
        if not net.get("throttle_enabled"):
            self.skipTest("run local validation with --keep-throttle")
        password = net.get("webirc", {}).get("password")
        if not password:
            self.skipTest("network manifest has no disposable WEBIRC password")
        leaf = leaf_servers(net)[0]

        clients = []
        for i in range(5):
            ip = "198.51.100.%d" % (10 + i)
            clients.append(self.webirc_client(leaf, password, ip, i))

        probe = clients[0]
        probe.send("WHOIS " + clients[1].nick)
        line = probe.expect(r" 311 ")
        self.assertIn("webirc.test", line)

        repeated_ip = "198.51.100.200"
        first = self.webirc_client(leaf, password, repeated_ip, "r1")
        second = self.webirc_client(leaf, password, repeated_ip, "r2")
        self.assertTrue(first.nick and second.nick)

        throttled = connect(leaf)
        self.addCleanup(throttled.close)
        throttled.send("WEBIRC %s cgiirc ur3.webirc.test %s" % (password, repeated_ip))
        throttled.expect(r"NOTICE ZUSR :You have been throttled", timeout=20)


if __name__ == "__main__":
    unittest.main()
