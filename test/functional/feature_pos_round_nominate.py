#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Nominations on real nodes (§6, §13): counted in time, refused forged or late.

node0 is the parent ("Bitcoin") chain; four producers, one committee key each
(quorum three), with the round-certificate height N, and node 5, a producer
whose key holds no stake: its engine admits nominations, and it never
nominates. With two members down the height stalls and the rounds run, each
with round proposers' nominations, which a peer on member 1 records. Node 5,
on the stalled tip and cut off from the committee, is then given by peers:
  * a nomination with its signature altered: refused, and its peer cut;
  * the same nomination as sent, before the round's propose step ends:
    counted, node 5's nominee for that round;
  * a later round's nomination held back until that round's propose step has
    ended: not counted, the round has no nominee there.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

N = 3
COMMITTEE = 4
PARENT_BLOCK_SECONDS = 600
PARENT_WARMUP_BLOCKS = 12


POS_MESSAGES = ["posproposal", "poscmpctprop", "getposprop", "posshare", "poscert", "getposcert", "posprevote",
                "posprecommit", "posnominate", "posvalvesig", "getposround", "posround", "getposmsgs"]


def raw_message(name):
    """A PoS message carried as its raw payload."""
    class Raw:
        msgtype = name.encode()

        def __init__(self, payload=b""):
            self.payload = payload

        def deserialize(self, f):
            self.payload = f.read()

        def serialize(self):
            return self.payload

        def __repr__(self):
            return "msg_%s(%d bytes)" % (name, len(self.payload))
    return Raw


RAW = {name: raw_message(name) for name in POS_MESSAGES}
for _name, _cls in RAW.items():
    MESSAGEMAP[_name.encode()] = _cls
# Blocks reach these peers too, in a form the test framework does not parse;
# the test needs none of them, so they are carried unread.
for _name in ("block", "cmpctblock", "headers", "blocktxn"):
    MESSAGEMAP[_name.encode()] = raw_message(_name)


class PosRelay(P2PInterface):
    """Keeps every PoS payload of each kind; asked for a body (getposprop), answers with `answer` if set;
    asked for a round's messages (getposround), answers that it holds none."""
    def __init__(self):
        super().__init__()
        self.got = {}
        self.answer = None


def _keep(name):
    def on(self, message):
        self.got.setdefault(name, []).append(message.payload)
        if name == "getposprop" and self.answer is not None:
            self.send_message(RAW["posproposal"](self.answer))
        if name == "getposround":
            # An empty inventory: a peer that never answers a query is dropped
            # when the query times out.
            self.send_message(RAW["posround"](message.payload + b"\x00"))
    return on


for _name in POS_MESSAGES:
    setattr(PosRelay, "on_" + _name, _keep(_name))


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosRoundNominateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2 + COMMITTEE
        self.stakers = [make_staker() for _ in range(COMMITTEE)]
        self.observer = make_staker()  # a key with no stake

    def producer_args(self, i, extra=()):
        return [
            "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
            "-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=%d" % COMMITTEE,
            "-posslotinterval=1", "-posblockspacing=5", "-posblockspacingheight=1", "-con_max_block_sig_size=8000",
            "-con_blocksubsidy=0", "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1",
            "-acceptnonstdtxn=1", "-par=1",
            "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
            "-mainchainrpcuser=%s" % self.rpc_u, "-mainchainrpcpassword=%s" % self.rpc_p,
            "-parentgenesisblockhash=%s" % self.parentgenesis, "-debug=validation",
            "-con_pos_round_certs_height=%d" % N,
        ] + list(extra) + getattr(self, "specs", [])

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        parent_args = ["-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0), "-validatepegin=0", "-initialfreecoins=0",
                       "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51"]
        self.add_nodes(1, [parent_args], chain=[chain])
        self.start_node(0)
        self.parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(self.parentgenesis)['time']
        self.rpc_u, self.rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.advance_parent(PARENT_WARMUP_BLOCKS)
        self.add_nodes(COMMITTEE + 1, [self.producer_args(i) for i in range(1, 2 + COMMITTEE)], chain=[chain] * (COMMITTEE + 1))
        self.start_node(1, extra_args=self.producer_args(1, ["-staker=%s:1" % pub for _, pub in self.stakers]))
        self.specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        for i in range(1, 1 + COMMITTEE):
            self.start_node(i, extra_args=self.producer_args(i, ["-posproducer", "-posproducerkey=%s" % self.stakers[i - 1][0]]))
        for a in range(1, 1 + COMMITTEE):
            for b in range(a + 1, 1 + COMMITTEE):
                self.connect_nodes(a, b)

    def advance_parent(self, blocks):
        parent = self.nodes[0]
        addr = parent.getnewaddress()
        for _ in range(blocks):
            self.parent_time += PARENT_BLOCK_SECONDS
            parent.setmocktime(self.parent_time)
            self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)

    def nominations(self, relay, height, parent):
        return [p for p in relay.got.get("posnominate", []) if int.from_bytes(p[0:4], "little") == height and p[4:36] == parent]

    def nominee(self, node, rnd):
        info = node.getposround()
        for r in info.get("rounds", []):
            if r["round"] == rnd:
                return r.get("nominee")
        return None

    def run_test(self):
        obs = 1 + COMMITTEE
        self.log.info("All four up: rounds certify past N")
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= N + 2 for i in range(1, obs)), timeout=300)
        relay = self.nodes[1].add_p2p_connection(PosRelay())
        self.stop_node(3)
        self.stop_node(4)
        time.sleep(5)
        tip = self.nodes[1].getblockcount()
        self.log.info("Two members down: the height above %d stalls; node 5 joins on the stalled tip, then is cut off" % tip)
        self.start_node(obs, extra_args=self.producer_args(obs, ["-posproducer", "-posproducerkey=%s" % self.observer[0]]))
        self.connect_nodes(obs, 1)
        self.wait_until(lambda: self.nodes[obs].getbestblockhash() == self.nodes[1].getbestblockhash(), timeout=60)
        self.disconnect_nodes(obs, 1)
        assert_equal(self.nodes[1].getblockcount(), tip)
        h = tip + 1
        parent = bytes.fromhex(self.nodes[1].getbestblockhash())[::-1]
        observer = self.nodes[obs]
        self.wait_until(lambda: observer.getposround().get("active"), timeout=60)

        self.log.info("A nomination as it is sent: refused forged, counted as sent")
        seen = len(self.nominations(relay, h, parent))
        self.wait_until(lambda: len(self.nominations(relay, h, parent)) > seen, timeout=300, )
        nom = self.nominations(relay, h, parent)[-1]
        rnd = int.from_bytes(nom[36:40], "little")
        block = nom[40:72][::-1].hex()
        forged = nom[:-3] + bytes([nom[-3] ^ 0x01]) + nom[-2:]
        f = observer.add_p2p_connection(PosRelay())
        r = observer.add_p2p_connection(PosRelay())
        f.send_message(RAW["posnominate"](forged))
        r.send_message(RAW["posnominate"](nom))
        self.wait_until(lambda: self.nominee(observer, rnd) == block, timeout=10)
        f.wait_for_disconnect(timeout=10)
        self.log.info("  round %d: node 5's nominee is %s; the forged copy's peer was cut" % (rnd, block[:16]))

        self.log.info("A later round's nomination, held until its propose step has ended: not counted")
        seen = len(self.nominations(relay, h, parent))
        self.wait_until(lambda: any(int.from_bytes(p[36:40], "little") > rnd for p in self.nominations(relay, h, parent)[seen:]), timeout=300)
        late = [p for p in self.nominations(relay, h, parent)[seen:] if int.from_bytes(p[36:40], "little") > rnd][0]
        late_rnd = int.from_bytes(late[36:40], "little")
        self.wait_until(lambda: observer.getposround()["round"] > late_rnd or
                        (observer.getposround()["round"] == late_rnd and observer.getposround()["step"] != "propose"), timeout=120)
        r.send_message(RAW["posnominate"](late))
        r.sync_with_ping()
        time.sleep(1)
        assert_equal(self.nominee(observer, late_rnd), None)
        assert r.is_connected
        self.log.info("  round %d: no nominee on node 5; the late nomination's peer kept (late is not a fault)" % late_rnd)


if __name__ == '__main__':
    PosRoundNominateTest().main()
