"""WHO half-op display and prefix filtering."""

import unittest

from ircclient import connect, leaf_servers, load_network, unique_nick


class WhoHalfopTest(unittest.TestCase):
    def client(self, server):
        c = connect(server)
        c.register()
        self.addCleanup(c.close)
        return c

    def test_who_shows_and_filters_halfops(self):
        net = load_network()
        leaf = leaf_servers(net)[0]
        chan = "#" + unique_nick("h")
        op = self.client(leaf)
        halfop = self.client(leaf)
        voice = self.client(leaf)

        for c in (op, halfop, voice):
            c.send("JOIN " + chan)
            c.expect(r" 366 ")
        op.expect(r"^:%s!\S+ JOIN :?%s" % (voice.nick, chan))

        op.send("MODE %s +h %s" % (chan, halfop.nick))
        op.expect(r" MODE %s .*\+h" % chan)
        op.send("MODE %s +v %s" % (chan, voice.nick))
        op.expect(r" MODE %s .*\+v" % chan)

        op.send("WHO " + chan)
        lines = op.lines_until(r" 315 ")
        halfop_lines = [l for l in lines if " 352 " in l and " " + halfop.nick + " " in l]
        self.assertTrue(halfop_lines, "no WHO reply for halfop: %r" % lines)
        self.assertRegex(halfop_lines[0], r" H% ")
        voice_lines = [l for l in lines if " 352 " in l and " " + voice.nick + " " in l]
        self.assertTrue(voice_lines, "no WHO reply for voice: %r" % lines)
        self.assertRegex(voice_lines[0], r" H\+ ")

        op.send("WHO +c %" + chan)
        lines = op.lines_until(r" 315 ")
        matches = [l for l in lines if " 352 " in l]
        result_nicks = [l.split()[7] for l in matches]
        self.assertIn(halfop.nick, result_nicks,
                      "halfop missing from %% filter: %r" % lines)
        self.assertNotIn(voice.nick, result_nicks,
                         "voice incorrectly matched %% filter: %r" % lines)
        self.assertNotIn(op.nick, result_nicks,
                         "chanop incorrectly matched %% filter: %r" % lines)


if __name__ == "__main__":
    unittest.main()
