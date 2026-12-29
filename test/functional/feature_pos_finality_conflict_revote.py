#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Two partitions sign distinct proposals in the same ordinary round."""

from collections import defaultdict
from decimal import Decimal
from io import BytesIO
import time

from feature_pos_round_messages import raw_message
from test_framework.address import base58_to_byte
from test_framework.key import ECKey
from test_framework.authproxy import JSONRPCException
from test_framework.messages import deser_string, hash256, ser_string, sha256
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.pos_finality import FinalityNetwork
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port


def le(height):
    return height.to_bytes(4, "little")


def wire(h):
    return bytes.fromhex(h)[::-1]


class Witness(P2PInterface):
    def __init__(self):
        super().__init__()
        self.events = defaultdict(list)

    def on_message(self, msg):
        if hasattr(msg, "payload"):
            self.events[msg.msgtype].append((time.monotonic(), msg.payload))
        else:
            super().on_message(msg)

    def on_inv(self, msg):
        pass

    def votes(self):
        return {v[72:74]: v for _, v in self.events[b"posprecommit"] if v[:4] == le(2)}

    def certs(self, h):
        for _, raw in self.events[b"posrndcert"]:
            if raw[:4] == le(h):
                yield raw[36:68], list(CScript(deser_string(BytesIO(raw[68:]))))


class ConflictRevote(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure(4)

    def args(self, i):
        return super().args(i) + ["-posfinalitywait=5", "-possettlewait=75", "-posblockspacing=7"]

    def mesh(self):
        for i, j in ((1, 2), (2, 1), (3, 4), (4, 3)):
            self.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")
        self.wait_until(lambda: all(len(n.getpeerinfo()) == 2 for n in self.members))
        for name in (b"headers block cmpctblock posproposal poscmpctprop getposprop poscert getposcert "
                     b"posprevote posprecommit posnominate getposround posround getposmsgs posrndcert "
                     b"posconfprf posrevnom posrevprev posrevprec posrevpolka posfinalsig posfinproof "
                     b"posevidence poshdrpair getposhdrs").split():
            MESSAGEMAP[name] = raw_message(name)
        self.witnesses = [self.nodes[i].add_p2p_connection(Witness(), dstaddr="127.0.0.1") for i in (1, 3)]

    def committee(self, node, h):
        anchor = wire(node.getblockheader(node.getblockhash(h-1))["anchorhash"])
        draw = sha256(anchor + le(h))
        return sorted((bytes.fromhex(pub) for _, pub in self.stakers),
                      key=lambda pub: hash256(ser_string(b"SEQSEAT") + draw + ser_string(pub)))

    def competing_blocks(self, *groups):
        """Each group of two nodes extends block 1 with its own keys, all by default."""
        left, right = self.members[:2], self.members[2:]
        a, b = left[0], right[0]
        keys = [k for k, _ in self.stakers]
        groups = groups or (keys, keys)
        a.createwallet(wallet_name="w", descriptors=True)
        addr = a.getnewaddress()
        genesis = a.getblock(a.getblockhash(0), 2)
        txid, coin = next((tx["txid"], o) for tx in genesis["tx"] for o in tx["vout"]
                          if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        fee = Decimal("0.001")
        spend = a.createrawtransaction([{"txid": txid, "vout": coin["n"]}],
                                      [{addr: coin["value"]-fee}, {"fee": fee}])

        def shared_parent():
            for i, leader in enumerate(keys):
                try:
                    a.generateposblock(leader, keys[:i]+keys[i+1:])
                    return True
                except JSONRPCException:
                    continue
            return False

        self.wait_until(shared_parent, timeout=30)
        parent = a.getblockhash(1)
        assert_equal(b.submitblock(a.getblock(parent, 0)), None)
        self.wait_until(lambda: all(n.getbestblockhash() == parent for n in self.members))
        # On both nodes, so that the group's block differs whoever makes it.
        for node in left:
            node.sendrawtransaction(spend)
        for (first, second), group in zip((left, right), groups):
            half = (len(group)+1)//2
            assert first.startposproducer(group[:half])["producing"]
            assert second.startposproducer(group[half:])["producing"]
        self.wait_walks()
        self.wait_until(lambda: all(n.getblockcount() == 2 for n in self.members), timeout=60)
        assert a.getblockhash(2) != b.getblockhash(2)
        return left, right

    def run_test(self):
        left, right = self.competing_blocks()
        a, b = left[0], right[0]
        # With no finality shares yet, equal-rank certificates tie on serialized hash.
        if wire(a.getblockhash(2)) > wire(b.getblockhash(2)):
            left, right = right, left
            self.witnesses.reverse()
        a, b = left[0], right[0]
        peer, other = self.witnesses
        winner, rival = a.getblockhash(2), b.getblockhash(2)
        self.wait_until(lambda: bool(peer.votes().keys() & other.votes().keys()), timeout=2)
        member = min(peer.votes().keys() & other.votes().keys())
        seat = int.from_bytes(member, "little")
        offender = self.committee(a, 2)[seat]
        first, second = sorted((peer.votes()[member], other.votes()[member]), key=hash256)
        assert_equal(first[:40], second[:40])
        assert first[40:72] != second[40:72]
        evidence = b"\x01" + le(2) + offender + ser_string(first) + ser_string(second)
        started = time.monotonic()
        for n in left:
            n.submitblock(b.getblock(rival, 0))
        peer.send_message(raw_message(b"posevidence")(evidence))
        self.members = left
        self.wait_until(lambda: all(n.getblockcount() == 1 for n in left), timeout=12)
        self.log.info("Conflicting certificates stopped ordinary production")
        self.wait_until(lambda: bool(peer.events[b"posrevnom"]), timeout=60)
        assert peer.events[b"posrevnom"][0][0] - started >= 2
        self.wait_final(2, timeout=90)
        assert_equal(a.getblockhash(2), winner)
        for cmd in (b"posconfprf", b"posrevprev", b"posrevpolka", b"posrevprec"):
            assert peer.events[cmd], cmd
        for cmd in (b"posprevote", b"posprecommit", b"posnominate"):
            assert not any(t > started+1 and data[:4] == le(2) for t, data in peer.events[cmd])
        block, pushes = next((h, p) for h, p in peer.certs(2) if len(p) == 6)
        assert_equal(block, wire(winner))
        assert_equal(pushes[1][0], 0x52)
        assert_equal(pushes[1][5:9], le(1))
        assert pushes[5].startswith(b"SEQCP")
        assert_equal(pushes[4], 4)
        self.wait_final(4, timeout=120)
        assert self.archived(a, 3, b"SEQEV")
        assert not self.archived(a, 3, b"SEQCP")
        assert not self.archived(a, 4, b"SEQEV")
        _, carried = next(peer.certs(4))
        bits = carried[3] if isinstance(carried[3], int) else carried[3][0]
        assert_equal(bits, 31 ^ (1 << self.committee(a, 4).index(offender)))
        assert not a.getblockheader(winner)["finalityconflict"]
        assert_raises_rpc_error(-8, "Expected the current", a.ackposfinalityconflict, "")
        proof = next(p for _, p in other.events[b"posfinproof"] if p[8:40] == wire(rival))
        peer.send_message(raw_message(b"posfinproof")(proof))
        self.wait_until(lambda: a.getblockheader(winner)["finalityconflict"])
        state = a.getblockheader(winner)
        assert state["unresolvedconflict"]
        assert a.ackposfinalityconflict(state["current_conflict_id"])
        acked = a.getblockheader(winner)
        assert acked["finalityconflict"] and acked["finalityconflict_acked"]
        assert not acked["unresolvedconflict"]

        # The other left member acknowledged nothing. It settles the conflict
        # by itself once its branch is ahead by its final history. Bitcoin
        # blocks of the first minute do not count.
        c = left[1]
        self.wait_until(lambda: c.getblockheader(winner)["unresolvedconflict"])
        seen = time.monotonic()
        blocks = 0
        while c.getblockheader(winner)["unresolvedconflict"]:
            blocks += 1
            assert blocks <= 20
            height = self.parent.getblockcount()+1
            self.advance(1)
            self.wait_until(lambda: c.getblockheader(c.getblockhash(
                c.getposfinality()["finalized_height"]))["anchorheight"] >= height, timeout=180)
        assert blocks >= 3
        assert time.monotonic()-seen > 70
        state = c.getblockheader(winner)
        assert state["finalityconflict"] and not state["finalityconflict_acked"]
        assert_equal({p["hash"]: p["settled"] for p in state["conflictproofs"]}[rival], True)
        assert_equal(c.getblockhash(2), winner)

        # Only final signatures cross from right to left. A separate
        # connection on the other member observes the synthesized X1(d).
        monitor = left[1].add_p2p_connection(Witness())
        for _, share in other.events[b"posfinalsig"]:
            if share[8:40] == wire(rival):
                peer.send_message(raw_message(b"posfinalsig")(share))
        self.wait_until(lambda: any(e[:5] == b"\x04"+le(2) for _, e in monitor.events[b"posevidence"]), timeout=10)

        # On the isolated right branch there is still just one certificate.
        # Present two signed nominations in one slot, then enough double
        # precommits to void that certificate without supplying its rival.
        observer = right[1].add_p2p_connection(Witness())
        nomination = peer.events[b"posrevnom"][0][1]
        assert_equal(nomination[:4], le(2))
        leader = self.committee(b, 2)[int.from_bytes(nomination[112:114], "little")]
        key = ECKey()
        key.set(base58_to_byte(next(k for k, pub in self.stakers if bytes.fromhex(pub) == leader))[0][:32], True)
        alternate = nomination[:44] + wire(rival) + nomination[76:114]
        assert alternate != nomination[:114]
        digest = sha256(b"SEQ/REVOTE_NOMINATE/1" + wire(b.getblockhash(0)) + alternate[:112])
        first, second = sorted((nomination, alternate + ser_string(key.sign_ecdsa(digest))), key=hash256)
        pair = b"\x05" + le(2) + leader + ser_string(first) + ser_string(second)
        other.send_message(raw_message(b"posevidence")(pair))
        self.wait_until(lambda: any(e == pair for _, e in observer.events[b"posevidence"]), timeout=10)
        for slot in peer.votes().keys() & other.votes().keys():
            staker = self.committee(b, 2)[int.from_bytes(slot, "little")]
            if staker == leader:
                continue
            first, second = sorted((peer.votes()[slot], other.votes()[slot]), key=hash256)
            pair = b"\x01" + le(2) + staker + ser_string(first) + ser_string(second)
            other.send_message(raw_message(b"posevidence")(pair))
        self.wait_until(lambda: any(p[:5] == b"\x01"+le(2) for _, p in observer.events[b"posconfprf"]), timeout=10)


if __name__ == "__main__":
    ConflictRevote().main()
