# testnet

Starts a small linked bahamut network on 127.0.0.1 and runs client tests
against it. Requires only `python3` (3.6+), the `openssl` CLI and a built
`src/ircd`, so it works the same on Linux, macOS, or CI.

```
hub.test    clients 16667, TLS clients 16697
 |-- leaf1.test   plain link, flags HZ   (clients 16668)
 `-- leaf2.test   TLS link,   flags HSZ  (clients 16669)
```

## Usage

From the repository root, after `./configure && make`:

```sh
tools/testnet/testnet.py test                 # start, run tests/, stop
tools/testnet/testnet.py test --pattern 'test_cap*'
tools/testnet/testnet.py test --keep          # leave it running afterwards
tools/testnet/testnet.py up                   # start only, then connect your client
tools/testnet/testnet.py down
tools/testnet/testnet.py test --ircd /path/to/other/ircd
```

Configs, certificates and logs are written to `tools/testnet/run/` (ignored
by git). The launcher refuses to use a nonempty directory unless it contains
the testnet ownership marker, and restarts remove only testnet-owned output.
Each run generates random oper and link passwords; `network.json` and the
server configs are written mode 600 in a mode 700 run directory because they
contain those credentials. Each server's oper control connection turns off
connection throttling at startup, since every client comes from 127.0.0.1.
Leaf connect blocks deliberately have no autoconnect port; after throttling is
disabled everywhere, the launcher issues oper `CONNECT` commands to link the
leaves. This avoids a startup race where the first link burst throttles the
control connection before it can disable throttling.

A network left running with `--keep` can be reused by later commands. If
`--ircd` is explicitly supplied while reusing it, the path must match the
binary recorded in `network.json`; stop the old network first when testing a
different build.

## Testing an externally managed network

`test` normally starts and stops local `ircd` processes. To test a network
that is already running — for example the six-server Vultr leaf/hub test
network — create a run directory containing `network.json` and pass
`--external`:

```sh
tools/testnet/testnet.py test --external --dir /path/to/run \
    --pattern 'test_leaf_matrix*'
```

The manifest format is:

```json
{
  "managed": false,
  "servers": [
    {"name": "leaf1.miniirc.test", "role": "leaf",
     "host": "192.0.2.11", "port": 6667},
    {"name": "hub1.miniirc.test", "role": "hub",
     "host": "192.0.2.21", "port": 6667}
  ]
}
```

Every entry needs a client `port`. `host` defaults to `127.0.0.1` for
compatibility with the original loopback network, `tls_port` is optional,
and `role` should be `leaf` or `hub`. The leaf-matrix test runs user,
channel, topic, mode, message, and part propagation checks across every
pair of leaf entries. Oper credentials are optional; include an `oper`
object only if the network deliberately exposes a disposable test oper. When
present, external mode uses it once per leaf before running tests to disable
connection throttling, since all harness clients normally originate from one
operator IP. Use a random test-only password; never credentials from a real
network.

For the Vultr topology, put leaf1 through leaf4 first in `servers` or mark
them with `"role": "leaf"`; the tests use roles rather than list position.
Because the Vultr network normally has no TLS client listener, the TLS test
skips itself when `tls_port` is absent.

## Writing tests

Add a `tests/test_*.py` file using `unittest` and the helpers in
`ircclient.py`:

```python
import unittest

from ircclient import connect, load_network

class AwayNotifyTest(unittest.TestCase):
    def test_example(self):
        net = load_network()
        c = connect(net["servers"][1])   # leaf1
        c.send("CAP REQ :away-notify")
        c.expect(r" CAP \S+ ACK ")
        c.register()
```

- `expect(regex)` consumes lines until one matches and returns it.
- `lines_until(regex)` returns every line it consumed.
- `wait_for_nick(nick)` waits until a user on another server is visible.
  Use it before messaging them, because the NICK may still be propagating.
- `sync()` sends a PING and waits for the PONG, so every earlier reply has
  arrived before you assert that something did *not* happen.
