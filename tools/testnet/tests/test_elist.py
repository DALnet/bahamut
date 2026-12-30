"""ELIST advertisement in RPL_ISUPPORT."""

import unittest

from ircclient import connect, leaf_servers, load_network


class ElistTest(unittest.TestCase):
    def test_isupport_advertises_uppercase_elist(self):
        net = load_network()
        c = connect(leaf_servers(net)[0])
        self.addCleanup(c.close)
        lines = c.register()
        isupport = [line for line in lines if " 005 " in line]
        self.assertTrue(isupport, "registration did not include RPL_ISUPPORT")
        self.assertTrue(
            any("ELIST=CMNTU" in line for line in isupport),
            "ELIST=CMNTU not advertised in %r" % isupport)
        self.assertFalse(
            any("ELIST=cmntu" in line for line in isupport),
            "lowercase ELIST token is still advertised")


if __name__ == "__main__":
    unittest.main()
