"""RWHO match flag M against nick!user@host/rname."""

import re
import unittest

from ircclient import connect, leaf_servers, load_network, unique_nick


class RwhoMaskTest(unittest.TestCase):
    def client(self, server):
        c = connect(server)
        c.register()
        self.addCleanup(c.close)
        return c

    def test_mask_regex_matches_across_fields(self):
        net = load_network()
        leaf = leaf_servers(net)[0]
        target = self.client(leaf)
        oper = self.client(leaf)
        oper.oper(net)

        # This regex deliberately spans nick, username, host and real-name
        # boundaries; no single existing n/u/g field regex can express it.
        pattern = r"^%s!~?test@[^/]+/testnet %s" % (re.escape(target.nick), re.escape(target.nick))
        oper.send("RWHO +M/n :" + pattern)
        lines = oper.lines_until(r" 315 ")
        matches = [l for l in lines if " 354 " in l]
        self.assertTrue(any(target.nick in l for l in matches),
                        "target missing from RWHO M results: %r" % lines)

        oper.send("RWHO +M/n :^" + unique_nick("absent") + "!")
        lines = oper.lines_until(r" 315 ")
        matches = [l for l in lines if " 354 " in l]
        self.assertFalse(any(target.nick in l for l in matches),
                         "non-matching regex returned target: %r" % lines)


if __name__ == "__main__":
    unittest.main()
