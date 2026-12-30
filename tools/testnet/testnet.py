#!/usr/bin/env python3
"""Start a small local bahamut network and run tests against it.

    tools/testnet/testnet.py up       # start hub + leaves, wait until linked
    tools/testnet/testnet.py test     # up (if needed), run tests/, down
    tools/testnet/testnet.py down     # stop every server
    tools/testnet/testnet.py test --external --dir RUNDIR
                                      # run tests against network.json in
                                      # RUNDIR without starting/stopping ircd

Only needs python3, the openssl CLI and a built src/ircd.
"""

import argparse
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import ircclient  # noqa: E402

DEFAULT_IRCD = os.path.join(REPO, "src", "ircd")
RUN_MARKER = ".bahamut-testnet"
RUN_MARKER_CONTENT = "bahamut testnet\n"
PORT_KEYS = ("port", "tls_port", "sport", "tls_sport")

# name, client port, server port, TLS server port, uplink (hub), link flags
SERVERS = [
    {"name": "hub.test", "port": 16667, "tls_port": 16697,
     "sport": 17000, "tls_sport": 17001, "uplink": None},
    {"name": "leaf1.test", "port": 16668, "tls_port": 16698,
     "sport": 17010, "tls_sport": 17011,
     "uplink": {"port": 17000, "flags": "HZ"}},          # plain + zip
    {"name": "leaf2.test", "port": 16669, "tls_port": 16699,
     "sport": 17020, "tls_sport": 17021,
     "uplink": {"port": 17001, "flags": "HSZ"}},         # TLS + zip
]


def server_conf(srv, oper, link_pass, webirc_pass):
    lines = [
        'global { name %s; info "testnet %s"; '
        'admin { "testnet"; "testnet"; "testnet"; }; };' % (srv["name"], srv["name"]),
        'options { network_name testnet; servtype hub; local_kline a@b; '
        'network_kline a@b; services_name services.test; stats_name stats.test; '
        'nshelpurl "http://localhost"; spamfilterurl "http://localhost"; };',
        "port { port %d; bind 127.0.0.1; flags i; };" % srv["port"],
        "port { port %d; bind 127.0.0.1; flags S; };" % srv["tls_port"],
        "port { port %d; bind 127.0.0.1; };" % srv["sport"],
        "port { port %d; bind 127.0.0.1; flags S; };" % srv["tls_sport"],
        "allow { ipmask webirc@127.0.0.1; passwd webirc.%s; class users; flags T; };"
        % webirc_pass,
        "allow { host *@*; class users; };",
        "class { name users; maxusers 500; pingfreq 90; maxsendq 100000; "
        "maxclones 500:500; };",
        "class { name servers; pingfreq 60; connfreq 5; maxsendq 5000000; "
        "maxlinks 10; };",
        "class { name opers; pingfreq 90; maxsendq 500000; };",
        "oper { name %s; passwd %s; access O; host *@*; class opers; };"
        % (oper["name"], oper["password"]),
    ]
    if srv["uplink"]:
        lines.append(
            "connect { name hub.test; host 127.0.0.1; apasswd %s; cpasswd %s; "
            "flags %s; class servers; };"
            % (link_pass, link_pass, srv["uplink"]["flags"]))
    else:
        for leaf in SERVERS[1:]:
            lines.append(
                "connect { name %s; host 127.0.0.1; apasswd %s; cpasswd %s; "
                "flags Z; class servers; };" % (leaf["name"], link_pass, link_pass))
    return "\n".join(lines) + "\n"


def port_open(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


def write_json_private(path, value):
    write_private(path, json.dumps(value, indent=2) + "\n")


def owned_run_dir(run_dir):
    try:
        with open(os.path.join(run_dir, RUN_MARKER)) as f:
            return f.read() == RUN_MARKER_CONTENT
    except OSError:
        return False


def prepare_run_dir(run_dir):
    """Reset only testnet-owned output, refusing unrelated directories."""
    if os.path.lexists(run_dir):
        if not os.path.isdir(run_dir) or os.path.islink(run_dir):
            raise SystemExit("%s exists and is not a testnet directory" % run_dir)
        if os.listdir(run_dir) and not owned_run_dir(run_dir):
            raise SystemExit(
                "%s is not empty and has no testnet ownership marker; "
                "choose another --dir" % run_dir)
        for srv in SERVERS:
            shutil.rmtree(os.path.join(run_dir, srv["name"]), ignore_errors=True)
        try:
            os.unlink(os.path.join(run_dir, "network.json"))
        except FileNotFoundError:
            pass
    else:
        os.makedirs(run_dir, mode=0o700)
    os.chmod(run_dir, 0o700)
    write_private(os.path.join(run_dir, RUN_MARKER), RUN_MARKER_CONTENT)


def ps_field(pid, field):
    env = os.environ.copy()
    env["COLUMNS"] = "10000"
    try:
        return subprocess.check_output(
            ["ps", "-o", field + "=", "-p", str(pid)],
            stderr=subprocess.DEVNULL, universal_newlines=True, env=env).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def linux_starttime(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def process_identity(pid):
    """Return the strongest process identity available through stdlib tools."""
    ident = {}
    starttime = linux_starttime(pid)
    if starttime:
        ident["linux_starttime"] = starttime
    try:
        ident["linux_cwd"] = os.readlink("/proc/%d/cwd" % pid)
    except OSError:
        pass
    for field in ("command", "lstart", "uid", "pgid", "sid"):
        value = ps_field(pid, field)
        if value:
            ident[field] = value
    return ident


def identity_matches(pid, ident):
    if not isinstance(ident, dict):
        return False
    if ident.get("linux_starttime"):
        if linux_starttime(pid) != ident["linux_starttime"]:
            return False
    elif ident.get("lstart"):
        if ps_field(pid, "lstart") != ident["lstart"]:
            return False
    else:
        return False
    if ident.get("linux_cwd"):
        try:
            if os.readlink("/proc/%d/cwd" % pid) != ident["linux_cwd"]:
                return False
        except OSError:
            return False
    for field in ("command", "uid", "pgid", "sid"):
        if ident.get(field) and ps_field(pid, field) != ident[field]:
            return False
    return True


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def read_pidfile(pidfile):
    try:
        with open(pidfile) as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("pid"), int):
            return data
    except (OSError, ValueError):
        pass
    return None


def server_processes(run_dir):
    entries = []
    if not os.path.isdir(run_dir):
        return entries
    for srv in SERVERS:
        pidfile = os.path.join(run_dir, srv["name"], "testnet.pid")
        data = read_pidfile(pidfile)
        if data:
            data["pidfile"] = pidfile
            entries.append(data)
    return entries


def process_is_testnet(entry):
    return alive(entry["pid"]) and identity_matches(
        entry["pid"], entry.get("identity"))


def is_up(run_dir):
    entries = server_processes(run_dir)
    return (len(entries) == len(SERVERS) and
            all(process_is_testnet(entry) for entry in entries))


def control_client(port, oper, timeout=60, disable_throttle=True):
    """Connect as an oper and turn off connection throttling.

    Every client and server link comes from 127.0.0.1, so the default
    throttle (3 connections in 15s) would z-line the tests.  Refused
    connects don't count towards it, so retry until the server listens.
    """
    deadline = time.time() + timeout
    while True:
        try:
            c = ircclient.Client(port)
            break
        except ConnectionRefusedError:
            if time.time() > deadline:
                raise SystemExit("server on port %d never started" % port)
            time.sleep(0.5)
    c.register()
    c.oper({"oper": oper})
    if disable_throttle:
        c.send("SET THROTTLE ENABLE off")
        c.expect(r"throttle ENABLE to OFF")
    return c


def wait_linked(c, net, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        c.send("LINKS")
        lines = c.lines_until(r" 365 ")
        found = {l.split()[3] for l in lines if " 364 " in l}
        if all(s["name"] in found for s in net["servers"]):
            return
        time.sleep(1)
    raise SystemExit("timed out waiting for servers to link")


def normalized_ircd(path):
    return os.path.realpath(os.path.abspath(path))


def requested_ircd(args):
    return normalized_ircd(args.ircd or DEFAULT_IRCD)


def reject_ircd_mismatch(args):
    """Do not silently reuse a network built from a different ircd."""
    if args.ircd is None or not is_up(args.dir):
        return
    try:
        with open(os.path.join(args.dir, "network.json")) as f:
            recorded = json.load(f).get("ircd")
    except (OSError, ValueError):
        recorded = None
    if not recorded or normalized_ircd(recorded) != normalized_ircd(args.ircd):
        raise SystemExit(
            "testnet in %s is already running a different ircd; "
            "run `down` first or omit --ircd to reuse it" % args.dir)


def check_ports_free():
    for srv in SERVERS:
        for key in PORT_KEYS:
            if port_open(srv[key]):
                raise SystemExit("%s port %d (%s) is already in use"
                                 % (srv["name"], srv[key], key))


def up(args):
    reject_ircd_mismatch(args)
    if is_up(args.dir):
        print("testnet already running in " + args.dir)
        return
    ircd = requested_ircd(args)
    if not os.access(ircd, os.X_OK):
        raise SystemExit("ircd binary not found: %s (run make first)" % ircd)
    if shutil.which("openssl") is None:
        raise SystemExit("openssl CLI is required")
    check_ports_free()

    prepare_run_dir(args.dir)
    try:
        start_servers(args, ircd)
    except BaseException:
        down(args)
        raise


def startup_interrupted(signum, frame):
    raise SystemExit("testnet startup interrupted")


def terminate_spawned(procs):
    """Terminate children while their trusted Popen handles are available."""
    for proc in procs:
        if proc.poll() is None:
            proc.terminate()
    deadline = time.time() + 5
    while time.time() < deadline:
        if all(proc.poll() is not None for proc in procs):
            return
        time.sleep(0.1)
    for proc in procs:
        if proc.poll() is None:
            proc.kill()
    for proc in procs:
        proc.wait()


def start_servers(args, ircd):
    old_sigterm = signal.signal(signal.SIGTERM, startup_interrupted)
    oper = {"name": "testoper", "password": secrets.token_hex(16)}
    link_pass = secrets.token_hex(16)
    webirc_pass = secrets.token_hex(16)
    net = {"servers": [{"name": s["name"], "host": "127.0.0.1",
                        "port": s["port"], "tls_port": s["tls_port"],
                        "role": "hub" if s["uplink"] is None else "leaf"}
                       for s in SERVERS],
           "oper": oper, "ircd": ircd, "managed": True,
           "webirc": {"password": webirc_pass},
           "throttle_enabled": bool(getattr(args, "keep_throttle", False))}
    write_json_private(os.path.join(args.dir, "network.json"), net)

    hub_control = None
    leaf_controls = {}
    procs = []
    try:
        for srv in SERVERS:
            sdir = os.path.join(args.dir, srv["name"])
            os.makedirs(sdir, mode=0o700)
            os.chmod(sdir, 0o700)
            write_private(os.path.join(sdir, "ircd.conf"),
                          server_conf(srv, oper, link_pass, webirc_pass))
            write_private(os.path.join(sdir, "ircd.motd"),
                          "testnet %s\n" % srv["name"])
            subprocess.check_call(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", "ircd.key", "-out", "ircd.crt", "-days", "30",
                 "-subj", "/CN=" + srv["name"]],
                cwd=sdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            log = open(os.path.join(sdir, "testnet.log"), "w")
            proc = subprocess.Popen([ircd, "-t"], cwd=sdir,
                                    stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT,
                                    start_new_session=True)
            log.close()
            procs.append(proc)
            c = control_client(
                srv["port"], oper,
                disable_throttle=not getattr(args, "keep_throttle", False))
            identity = process_identity(proc.pid)
            if not identity:
                raise SystemExit("could not establish process identity for %s"
                                 % srv["name"])
            write_json_private(os.path.join(sdir, "testnet.pid"), {
                "pid": proc.pid,
                "server": srv["name"],
                "ircd": ircd,
                "identity": identity,
            })
            if hub_control is None:
                hub_control = c
            else:
                leaf_controls[srv["name"]] = c

        print("servers started, linking leaves...")
        for leaf in SERVERS[1:]:
            c = leaf_controls[leaf["name"]]
            c.send("CONNECT hub.test %d" % leaf["uplink"]["port"])
            c.expect(r"Connecting to hub\.test")
            c.close()

        try:
            wait_linked(hub_control, net, 180)
        finally:
            hub_control.close()
    except BaseException:
        terminate_spawned(procs)
        raise
    finally:
        signal.signal(signal.SIGTERM, old_sigterm)
    print("testnet up: " + ", ".join("%s:%d" % (s["name"], s["port"])
                                     for s in SERVERS))


def unlink_quietly(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def down(args):
    entries = server_processes(args.dir)
    if not entries:
        return

    warnings = []
    signaled = []
    for entry in entries:
        if process_is_testnet(entry):
            try:
                os.kill(entry["pid"], signal.SIGTERM)
                signaled.append(entry)
            except OSError as exc:
                warnings.append("could not signal pid %d: %s"
                                % (entry["pid"], exc))
        else:
            if alive(entry["pid"]):
                warnings.append(
                    "not signaling pid %d for %s: process identity is missing "
                    "or does not match" % (entry["pid"], entry.get("server", "server")))
            else:
                unlink_quietly(entry["pidfile"])

    deadline = time.time() + 10
    for entry in signaled:
        while time.time() < deadline:
            if not process_is_testnet(entry):
                break
            time.sleep(0.2)

    for entry in signaled:
        if process_is_testnet(entry):
            try:
                os.kill(entry["pid"], signal.SIGKILL)
            except OSError as exc:
                warnings.append("could not kill pid %d: %s"
                                % (entry["pid"], exc))

    deadline = time.time() + 2
    for entry in signaled:
        while time.time() < deadline and process_is_testnet(entry):
            time.sleep(0.1)
        if process_is_testnet(entry):
            warnings.append("pid %d for %s is still running"
                            % (entry["pid"], entry.get("server", "server")))
        else:
            unlink_quietly(entry["pidfile"])

    if warnings:
        for warning in warnings:
            print(warning, file=sys.stderr)
    else:
        print("testnet down")


def disable_external_throttling(net):
    """Disable client throttling on externally managed leaf servers.

    Matrix tests intentionally reconnect one client host many times.  The
    disposable networks may include test oper credentials in network.json;
    when present, use them once per leaf so the propagation tests exercise
    normal routing rather than anti-abuse connection limits.
    """
    if not net.get("oper"):
        return 0
    count = 0
    for srv in ircclient.leaf_servers(net):
        ctl = ircclient.connect(srv)
        try:
            ctl.register(nick=ircclient.unique_nick("ctl"))
            ctl.oper(net)
            ctl.send("SET THROTTLE ENABLE off")
            ctl.expect(r"set throttle ENABLE to OFF")
        finally:
            ctl.close()
        count += 1
    return count


def test(args):
    if args.external:
        if not os.path.exists(os.path.join(args.dir, "network.json")):
            raise SystemExit("no network.json in external test dir: %s" % args.dir)
        net = ircclient.load_network(args.dir)
        count = disable_external_throttling(net)
        if count:
            print("disabled client throttling on %d leaf servers" % count, flush=True)
        started = False
    else:
        reject_ircd_mismatch(args)
        started = not is_up(args.dir)
    os.environ["TESTNET_DIR"] = args.dir
    try:
        if started:
            up(args)
        loader = unittest.TestLoader()
        suite = loader.discover(os.path.join(HERE, "tests"),
                                pattern=args.pattern, top_level_dir=HERE)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    finally:
        if started and not args.keep:
            down(args)
    sys.exit(0 if result.wasSuccessful() else 1)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["up", "down", "test"])
    p.add_argument("--ircd", default=None,
                   help="ircd binary to run (default: src/ircd)")
    p.add_argument("--dir", default=ircclient.DEFAULT_RUN_DIR,
                   help="where server configs and logs are written")
    p.add_argument("--pattern", default="test_*.py",
                   help="test file pattern for the test command")
    p.add_argument("--keep", action="store_true",
                   help="leave the network running after test")
    p.add_argument("--external", action="store_true",
                   help="use network.json in --dir without managing local ircd processes")
    p.add_argument("--keep-throttle", action="store_true",
                   help="leave connection throttling enabled for throttle tests")
    args = p.parse_args()
    args.dir = os.path.abspath(args.dir)
    {"up": up, "down": down, "test": test}[args.command](args)


if __name__ == "__main__":
    main()
