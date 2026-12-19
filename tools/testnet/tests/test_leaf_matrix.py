"""Propagation matrix across every pair of leaf servers in network.json."""

import itertools
import unittest

from ircclient import connect, leaf_servers, load_network, unique_nick


class LeafMatrixTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.net = load_network()
        cls.leaves = leaf_servers(cls.net)
        if len(cls.leaves) < 2:
            raise unittest.SkipTest("need at least two leaf servers")

    def client(self, server):
        c = connect(server)
        c.register()
        self.addCleanup(c.close)
        return c

    def test_user_channel_topic_mode_and_message_matrix(self):
        for left, right in itertools.combinations(self.leaves, 2):
            pair = "%s<->%s" % (left["name"], right["name"])
            with self.subTest(pair=pair):
                a = self.client(left)
                b = self.client(right)

                a.wait_for_nick(b.nick)
                token = unique_nick("matrix")
                a.send("PRIVMSG %s :%s" % (b.nick, token))
                b.expect(r"^:%s!\S+ PRIVMSG %s :%s" % (a.nick, b.nick, token))

                chan = "#" + unique_nick("m")
                topic = "topic " + unique_nick("t")
                a.send("JOIN " + chan)
                a.expect(r" 366 ")
                a.send("TOPIC %s :%s" % (chan, topic))
                a.expect(r" TOPIC %s :%s" % (chan, topic))

                b.send("JOIN " + chan)
                joined = b.lines_until(r" 366 ")
                a.expect(r"^:%s!\S+ JOIN :?%s" % (b.nick, chan))
                if not any(" 332 " in l and topic in l for l in joined):
                    b.expect(r" TOPIC %s :%s" % (chan, topic))

                a.send("MODE %s +m" % chan)
                b.expect(r" MODE %s( :?)?\+m" % chan)
                a.send("MODE %s -m" % chan)
                b.expect(r" MODE %s( :?)?-m" % chan)

                token = unique_nick("chanmsg")
                b.send("PRIVMSG %s :%s" % (chan, token))
                a.expect(r"^:%s!\S+ PRIVMSG %s :%s" % (b.nick, chan, token))

                a.send("PART " + chan)
                b.expect(r"^:%s!\S+ PART :?%s" % (a.nick, chan))

if __name__ == "__main__":
    unittest.main()
