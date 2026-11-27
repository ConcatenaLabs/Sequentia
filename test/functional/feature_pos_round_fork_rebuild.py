#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A rebuild anchored on the fork block after a Bitcoin cut-back (the TN1 shape).

Six unmodified producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap, which here only forwards. The
chain certifies X at height h on Bitcoin block A. Bitcoin then replaces A: X
drops, and the leaders rebuild h anchored on the fork block F, below A on A's
own history. Two minutes later Bitcoin grows a block B on F's other branch, and
afterwards returns to A.

Pass, on either engine: no block anchored on F is certified at h while X's
signers are bound to X (a precommit or a share on X is released by nothing on
A's history); the height is certified on B; and when Bitcoin returns to A and
X revives, h holds one certificate on that branch, not two. TN1 counted two
heights on the testnet (v25.2.7) that held two quorum certificates each, one
Bitcoin return from being on one branch, by the timed release this binary's
signing check does not apply to a replaced anchor.
"""
import time

import feature_pos_round_second_certificate as sc
from feature_pos_round_second_certificate import MEMBERS


class PosRoundForkRebuildTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def mine_parent(self, blocks, step=60):
        parent = self.nodes[0]
        addr = parent.getnewaddress()
        out = []
        for _ in range(blocks):
            self.parent_time += step
            parent.setmocktime(self.parent_time)
            out += self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)
        return out

    def certified_on(self, node, height, anchors):
        """Certified blocks at `height` known to `node` whose anchors are in `anchors`."""
        return {b for b in self.certified_at(node, height) if node.getblockheader(b)["anchorhash"] in anchors}

    def run_test(self):
        m1, parent = self.nodes[1], self.nodes[0]
        self.log.info("Engine: %s; 60 s spacing, window 6,750 ms, six seats" % self.options.engine)
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        f = parent.getbestblockhash()
        a = self.mine_parent(1)[0]
        self.log.info("Bitcoin grows A (%s) on F (%s); the chain certifies a block on A" % (a[:16], f[:16]))
        self.wait_until(lambda: all(self.nodes[i].getblockheader(self.nodes[i].getbestblockhash())["anchorhash"] == a for i in MEMBERS), timeout=600)
        tip = m1.getblockcount()
        h = min(x for x in range(1, tip + 1) if m1.getblockheader(m1.getblockhash(x))["anchorhash"] == a)
        x = m1.getblockhash(h)
        assert m1.getblockheader(x)["poscertified"]
        self.log.info("  X = %s at height %d, anchored on A, certified" % (x[:16], h))
        self.log.info("Bitcoin replaces A: X drops; the rebuild anchors on F")
        parent.invalidateblock(a)
        self.wait_until(lambda: all(self.nodes[i].getblockcount() < h or self.nodes[i].getblockhash(h) != x for i in MEMBERS), timeout=120)
        time.sleep(120)
        on_f = set()
        for i in MEMBERS:
            on_f |= self.certified_on(self.nodes[i], h, {f})
        self.log.info("  certified at %d on F in two minutes: %s" % (h, sorted(b[:16] for b in on_f) or "none"))
        self.log.info("Bitcoin grows B on F's other branch: the chain certifies %d on B" % h)
        b = self.mine_parent(1)[0]
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h and
                                    self.nodes[i].getblockheader(self.nodes[i].getblockhash(h))["anchorhash"] in {b, f}
                                    and self.nodes[i].getblockheader(self.nodes[i].getblockhash(h))["poscertified"] for i in MEMBERS), timeout=600)
        z = m1.getblockhash(h)
        self.log.info("  %s at %d, anchored on %s, certified" % (z[:16], h, "B" if m1.getblockheader(z)["anchorhash"] == b else "F"))
        self.log.info("Bitcoin returns to A: X revives")
        parent.invalidateblock(b)
        parent.reconsiderblock(a)
        self.mine_parent(1)
        parent.reconsiderblock(b)
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h and self.nodes[i].getblockhash(h) == x for i in MEMBERS), timeout=600)
        on_a_branch = set()
        for i in MEMBERS:
            on_a_branch |= self.certified_on(self.nodes[i], h, {a, f})
        self.log.info("  certified at %d on A's branch (anchored on A or F): %s" % (h, sorted(c[:16] for c in on_a_branch)))
        assert on_f == set(), "a block anchored on the fork block certified at %d while X's signers were bound: %s" % (h, sorted(on_f))
        assert on_a_branch == {x}, "two certificates at height %d on one Bitcoin branch: %s" % (h, sorted(on_a_branch))
        self.log.info("No certificate on F at %d; one certificate at %d on A's branch after the return" % (h, h))
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundForkRebuildTest().main()
