#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""No second certificate at one height with no dishonest member (FS2 run 4, §10).

Six unmodified producers, one key each, at the testnet's block settings (60 s
spacing, -poswindowms=6750), joined in a full mesh through a frame-level tap:
the network plus one passive peer. At one target height the tap records, and
withholds from the members, every signature on the first block signed there,
X (a share on the legacy engine, a precommit on the rounds). The members then
act by their own rules; afterwards X's certificate is built from the recorded
signatures alone and given to an observer O that holds neither block.

  * Legacy engine (--engine=legacy, today's collections): the members release
    their share-lock and certify another block Y at that height; with X's
    certificate on O, two certificates exist at one height. The test fails.
  * Rounds (the default): the members, locked on X by their precommits, certify
    no other block there; X is certified on O, and once the tap lets X's
    precommits through, on every member. The test passes.

The legacy run aggregates the recorded shares with an external tool
(--blsagg, FS2's blsagg.cpp built against src/libblst.a).
"""
import hashlib
import itertools
import os
import shutil
import socket
import struct
import subprocess
import threading
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import get_auth_cookie, get_datadir_path, p2p_port, rpc_port

N = 3
MEMBERS = range(1, 7)
O = 7
PARENT_BLOCK_SECONDS = 600


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


def compact(n):
    if n < 253:
        return bytes([n])
    if n < 0x10000:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def read_compact(b, o):
    c = b[o]
    if c < 253:
        return c, o + 1
    if c == 253:
        return struct.unpack_from("<H", b, o + 1)[0], o + 3
    return struct.unpack_from("<I", b, o + 1)[0], o + 5


def read_vec(b, o):
    n, o = read_compact(b, o)
    return b[o:o + n], o + n


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def push(b):
    if len(b) < 76:
        return bytes([len(b)]) + b
    return b"\x4c" + bytes([len(b)]) + b


def parse_header(h):
    out = {"height": struct.unpack_from("<I", h, 72)[0], "time": struct.unpack_from("<I", h, 68)[0]}
    n, o = read_compact(h, 112)
    out["challenge"] = h[o:o + n]
    o += n
    n, o = read_compact(h, o)
    out["solution"] = h[o:o + n]
    out["end"] = o + n
    return out


def solution_has_seats(sol):
    o = 0
    for _ in range(3):
        c = sol[o]
        o += (2 + sol[o + 1]) if c == 0x4c else (1 + c)
    return o != len(sol)


POS_MESSAGES = ["posproposal", "poscmpctprop", "getposprop", "posshare", "poscert", "getposcert", "posprevote",
                "posprecommit", "posnominate", "posvalvesig", "getposround", "posround", "getposmsgs"]


def raw_message(name):
    class Raw:
        msgtype = name.encode()

        def __init__(self, payload=b""):
            self.payload = payload

        def deserialize(self, f):
            self.payload = f.read()

        def serialize(self):
            return self.payload
    return Raw


RAW = {name: raw_message(name) for name in POS_MESSAGES}
for _name, _cls in RAW.items():
    MESSAGEMAP[_name.encode()] = _cls
for _name in ("block", "cmpctblock", "headers", "blocktxn"):
    MESSAGEMAP[_name.encode()] = raw_message(_name)


class PosPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.got = {}
        self.answer = None

    def on_message(self, message):
        name = message.msgtype.decode()
        if name in POS_MESSAGES:
            self.got.setdefault(name, []).append(message.payload)
            if name == "getposprop" and self.answer is not None:
                self.send_message(RAW["posproposal"](self.answer))
            if name == "getposround":
                self.send_message(RAW["posround"](message.payload + b"\x00"))
            return
        super().on_message(message)


class Tap:
    """Records the gossip; at the target height withholds every signature on the first block signed there."""

    def __init__(self, rounds):
        self.rounds = rounds
        self.lock = threading.Lock()
        self.height = None
        self.target = None
        self.release = False
        self.sigs = {}          # block hash -> {signer: payload}
        self.proposals = {}     # block hash -> (height, unsigned header, leader sig, body)
        self.proposal_seen = {}  # block hash -> (height, stamp, when the tap first saw it cross)
        self.held = 0

    def proposal(self, payload, is_compact):
        h = parse_header(payload)
        n = len(h["challenge"])
        unsigned_end = 112 + len(compact(n)) + n
        block_hash = dsha(payload[:unsigned_end])[::-1].hex()
        if is_compact:
            if payload[-1] != 0:
                return
            body = compact(1) + payload[h["end"]:-1]
        else:
            body = payload[h["end"]:]
        sol = h["solution"]
        sig = sol[1:1 + sol[0]] if sol and sol[0] < 76 else b""
        with self.lock:
            self.proposals.setdefault(block_hash, (h["height"], payload[:unsigned_end], sig, body))
            self.proposal_seen.setdefault(block_hash, (h["height"], h["time"], time.time()))

    def frame(self, cmd, payload):
        """Every frame the tap forwards (for a test that counts what crossed)."""

    def signature(self, payload):
        """True when the frame goes on."""
        if self.rounds:
            height = struct.unpack_from("<I", payload, 0)[0]
            block_hash = payload[40:72][::-1].hex()
            signer = payload[72:74] + payload[36:40]  # member, round
            value = payload
        else:
            block_hash = payload[:32][::-1].hex()
            o = 32
            pub, o = read_vec(payload, o)
            for _ in range(3):
                _, o = read_vec(payload, o)
            share, o = read_vec(payload, o)
            known = self.proposals.get(block_hash)
            height = known[0] if known else None
            signer, value = pub, share
        with self.lock:
            self.sigs.setdefault(block_hash, {})[signer] = value
            if self.height is not None and self.target is None and height == self.height:
                self.target = block_hash
            if block_hash == self.target and not self.release:
                self.held += 1
                return False
        return True


def solution_pushes(sol):
    """The pushes of a certificate solution, each as the bytes it pushes."""
    out, o = [], 0
    while o < len(sol):
        c = sol[o]
        if 1 <= c <= 75:
            out.append(sol[o + 1:o + 1 + c])
            o += 1 + c
        elif c == 0x4c:
            out.append(sol[o + 2:o + 2 + sol[o + 1]])
            o += 2 + sol[o + 1]
        elif c == 0:
            out.append(b"")
            o += 1
        elif 0x51 <= c <= 0x60:
            out.append(bytes([c - 0x50]))
            o += 1
        else:
            out.append(bytes([c]))
            o += 1
    return out


def certificate_round(header_hex):
    """A round certificate's round (its second push, four bytes little-endian);
    "escape" for the escape form; None for any other form."""
    items = solution_pushes(parse_header(bytes.fromhex(header_hex))["solution"])
    if len(items) != 5:
        return None
    if len(items[1]) == 4:
        return struct.unpack("<I", items[1])[0]
    if items[1] == b"\x56":
        return "escape"
    return None


class Link:
    """One TCP connection pair, parsed into P2P frames in each direction."""

    def __init__(self, tap, listen_port, target_port):
        self.tap = tap
        self.target = target_port
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", listen_port))
        self.port = self.srv.getsockname()[1]  # listen_port 0: the system assigns a free one
        self.srv.listen(2)
        self.socks = [self.srv]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            t = socket.create_connection(("127.0.0.1", self.target))
            for s in (c, t):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.socks += [c, t]
            threading.Thread(target=self.pump, args=(c, t), daemon=True).start()
            threading.Thread(target=self.pump, args=(t, c), daemon=True).start()

    def pump(self, src, dst):
        buf = b""
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                buf += data
                while len(buf) >= 24:
                    n = struct.unpack_from("<I", buf, 16)[0]
                    if len(buf) < 24 + n:
                        break
                    frame, buf = buf[:24 + n], buf[24 + n:]
                    cmd = frame[4:16].rstrip(b"\0")
                    payload = frame[24:]
                    go = True
                    self.tap.frame(cmd, payload)
                    if cmd == b"posproposal":
                        self.tap.proposal(payload, False)
                    elif cmd == b"poscmpctprop":
                        self.tap.proposal(payload, True)
                    elif cmd == (b"posprecommit" if self.tap.rounds else b"posshare"):
                        go = self.tap.signature(payload)
                    if go:
                        dst.sendall(frame)
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass


class PosRoundSecondCertificateTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--engine", default="rounds", choices=["rounds", "legacy"])
        parser.add_argument("--blsagg", default="", help="the share aggregator, for --engine=legacy")

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 8
        self.rpc_timeout = 120
        self.stakers = [make_staker() for _ in MEMBERS]
        self.observer = make_staker()

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def base_args(self, i):
        args = [
            "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
            "-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=6",
            "-posslotinterval=1", "-posblockspacing=60", "-posblockspacingheight=1", "-poswindowms=6750",
            "-con_max_block_sig_size=8000",
            "-con_blocksubsidy=0", "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1",
            "-acceptnonstdtxn=1", "-par=1", "-debug=validation",
            "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
            "-mainchainrpcuser=%s" % self.rpc_u, "-mainchainrpcpassword=%s" % self.rpc_p,
            "-parentgenesisblockhash=%s" % self.parentgenesis,
        ]
        if self.options.engine == "rounds":
            args.append("-con_pos_round_certs_height=%d" % N)
        return args + getattr(self, "specs", [])

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        self.add_nodes(1, [["-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0), "-validatepegin=0", "-initialfreecoins=0",
                            "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51"]], chain=[chain])
        self.start_node(0)
        self.parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(self.parentgenesis)['time']
        self.rpc_u, self.rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        addr = self.nodes[0].getnewaddress()
        for _ in range(12):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, addr, sync_fun=self.no_op)
        self.add_nodes(7, [self.base_args(i) for i in range(1, 8)], chain=[chain] * 7)
        self.start_node(1, extra_args=self.base_args(1) + ["-staker=%s:1" % pub for _, pub in self.stakers])
        bls = [self.nodes[1].getblsregistration(wif)["spec"] for wif, _ in self.stakers]
        self.specs = ["-staker=%s:%d%s" % (pub, self.weight_of(k + 1), bls[self.bls_of(k + 1) - 1])
                      for k, (_, pub) in enumerate(self.stakers)]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        for i in MEMBERS:
            self.start_node(i, extra_args=self.base_args(i) + ["-posproducer=1", "-posproducerkey=%s" % self.stakers[i - 1][0]])
        observer = ["-posproducer=1", "-posproducerkey=%s" % self.observer[0]] if self.options.engine == "rounds" else []
        self.start_node(O, extra_args=self.base_args(O) + observer)
        self.tap = self.make_tap(self.options.engine == "rounds")
        self.links = []
        # The tap's listening ports are the system's (bound to port 0, so free
        # when taken); the nodes' own are the framework's.
        self.link_ports = {}
        for x, y in itertools.combinations(MEMBERS, 2):
            link = self.make_link(0, x, y)
            self.links.append(link)
            self.link_ports[(x, y)] = link.port
            self.nodes[x].addnode("127.0.0.1:%d" % link.port, "onetry")
        self.wait_until(lambda: all(len(self.nodes[i].getpeerinfo()) == 5 for i in MEMBERS), timeout=40)

    def weight_of(self, i):
        """Member i's stake weight (its seats follow from it)."""
        return 1

    def bls_of(self, i):
        """The member whose BLS registration member i's stake carries (itself by default)."""
        return i

    def member_args(self, i):
        return self.base_args(i) + ["-posproducer=1", "-posproducerkey=%s" % self.stakers[i - 1][0]]

    def restart_member(self, i, extra=()):
        """Start member i again and connect it back into the tap's mesh."""
        self.start_node(i, extra_args=self.member_args(i) + list(extra))
        for (x, y), port in self.link_ports.items():
            if i not in (x, y):
                continue
            other = y if x == i else x
            if self.nodes[other].running:
                self.nodes[x].addnode("127.0.0.1:%d" % port, "onetry")  # the link's first member dials

    def make_tap(self, rounds):
        return Tap(rounds)

    def make_link(self, port, x, y):
        """The tap's link from member x to member y, listening on `port`."""
        return Link(self.tap, port, p2p_port(y))

    def certified_at(self, node, height):
        out = set()
        for t in node.getchaintips():
            h = t["hash"]
            if t["height"] < height:
                continue
            while True:
                hdr = node.getblockheader(h)
                if hdr["height"] == height:
                    if hdr.get("poscertified"):
                        out.add(h)
                    break
                h = hdr["previousblockhash"]
        return out

    def legacy_assemble(self, block_hash, seats_form):
        height, unsigned, leader_sig, body = self.tap.proposals[block_hash]
        shares = list(self.tap.sigs[block_hash].values())
        agg = bytes.fromhex(subprocess.check_output([self.options.blsagg] + [s.hex() for s in shares]).decode().strip())
        n = len(shares)
        for bits in itertools.combinations(range(6), n):
            sol = push(leader_sig) + push(agg) + push(bytes([sum(1 << b for b in bits)]))
            if seats_form:
                sol += bytes([0x50 + n])
            raw = unsigned + compact(len(sol)) + sol + body
            if self.nodes[O].submitblock(raw.hex()) is None:
                return True
        return False

    def run_test(self):
        rounds = self.options.engine == "rounds"
        m1, o = self.nodes[1], self.nodes[O]
        self.log.info("Engine: %s; 60 s spacing, window 6,750 ms, six seats" % self.options.engine)
        self.wait_until(lambda: m1.getblockcount() >= N + 1, timeout=900)
        self.wait_until(lambda: len({self.nodes[i].getbestblockhash() for i in MEMBERS}) == 1, timeout=180)
        base = m1.getblockcount()
        H = base + 1
        for h in range(o.getblockcount() + 1, base + 1):
            o.submitblock(m1.getblock(m1.getblockhash(h), 0))
        assert o.getblockcount() == base
        with self.tap.lock:
            self.tap.height = H
        self.log.info("Target height %d: every signature on the first block signed there is withheld" % H)
        self.wait_until(lambda: self.tap.target is not None, timeout=600)
        x = self.tap.target
        # The members act by their own rules for five block intervals.
        deadline = time.time() + 300
        while time.time() < deadline and not any(self.nodes[i].getblockcount() >= H for i in MEMBERS):
            time.sleep(2)
        members_at_h = {self.nodes[i].getblockhash(H) for i in MEMBERS if self.nodes[i].getblockcount() >= H}
        self.log.info("  X = %s; %d signature(s) withheld; the members' block(s) at %d: %s"
                      % (x[:16], self.tap.held, H, sorted(b[:16] for b in members_at_h) or "none"))
        self.log.info("X's certificate from the recorded signatures, to the observer")
        if rounds:
            relay = m1.add_p2p_connection(PosPeer())
            relay.send_message(RAW["getposprop"](bytes.fromhex(x)[::-1]))
            self.wait_until(lambda: relay.got.get("posproposal"), timeout=30)
            feeder = o.add_p2p_connection(PosPeer())
            feeder.answer = relay.got["posproposal"][-1]
            for payload in self.tap.sigs[x].values():
                feeder.send_message(RAW["posprecommit"](payload))
            self.wait_until(lambda: o.getblockcount() >= H, timeout=120)
        else:
            y = sorted(members_at_h)[0] if members_at_h else None
            seats_form = y is not None and solution_has_seats(parse_header(bytes.fromhex(m1.getblockheader(y, False)))["solution"])
            assert self.legacy_assemble(x, seats_form), "X's certificate could not be assembled"
        self.log.info("  the observer's block at %d: %s (certified %s)" % (H, o.getblockhash(H)[:16], o.getblockheader(o.getblockhash(H))["poscertified"]))
        with self.tap.lock:
            self.tap.release = True
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= H for i in MEMBERS), timeout=900)
        certified = set()
        for i in list(MEMBERS) + [O]:
            certified |= self.certified_at(self.nodes[i], H)
        self.log.info("Certified blocks at height %d across the members and the observer: %s"
                      % (H, sorted(b[:16] for b in certified)))
        assert len(certified) == 1, "two certificates at height %d: %s" % (H, sorted(certified))
        assert certified == {x}, (certified, x)
        self.log.info("One certificate at height %d: X, on the observer and on every member" % H)
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundSecondCertificateTest().main()
