"""SQUIT parameter validation."""

import unittest

from ircclient import connect, leaf_servers, load_network


class SquitParamsTest(unittest.TestCase):
    def test_oper_squit_without_parameters_returns_needmoreparams(self):
        net = load_network()
        c = connect(leaf_servers(net)[0])
        self.addCleanup(c.close)
        c.register()
        c.oper(net)
        c.send("SQUIT")
        line = c.expect(r" 461 ")
        self.assertIn("SQUIT", line)
        c.send("PING :still-connected")
        c.expect(r"PONG .*still-connected")


if __name__ == "__main__":
    unittest.main()
