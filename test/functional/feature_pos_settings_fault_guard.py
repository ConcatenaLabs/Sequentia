#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only PoS fault-injection switches are refused via settings.json on named networks.

SelectParams() runs before InitSettings() in bitcoind.cpp, so settings.json is
loaded after CSequentiaParams / CTestNetParams constructors have already run.
Post-InitSettings validation must refuse startup on `test` and `sequentia` if
any `-posdebug*`, `-posbyzantine*`, or `-posgossip*` fault switch is present in
`settings.json`.
"""

import json
import os
import signal
import subprocess
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import p2p_port, rpc_port


class PosSettingsFaultGuardTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 0

    def setup_network(self):
        pass

    def check_refused(self, label, chain, net_subdir, setting_key, setting_val, extra_cli=()):
        dd = os.path.join(self.options.tmpdir, label)
        net_dir = os.path.join(dd, net_subdir)
        os.makedirs(net_dir, exist_ok=True)
        with open(os.path.join(net_dir, "settings.json"), "w", encoding="utf-8") as f:
            json.dump({setting_key: setting_val}, f)

        cmd = [
            self.options.bitcoind,
            f"-chain={chain}",
            f"-datadir={dd}",
            "-connect=0",
            "-listen=0",
            "-server=0",
            "-validateanchor=0",
            f"-port={p2p_port(1)}",
            f"-rpcport={rpc_port(1)}",
            "-printtoconsole",
        ] + list(extra_cli)

        self.log.info("Verifying %s refuses %s=%r in %s/settings.json", chain, setting_key, setting_val, net_subdir)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        timed_out = False
        try:
            out, _ = proc.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.kill(proc.pid, signal.SIGTERM)
            try:
                out, _ = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                os.kill(proc.pid, signal.SIGKILL)
                out, _ = proc.communicate(timeout=5)

        assert not timed_out, (
            f"sequentiad -chain={chain} started instead of refusing {setting_key} in settings.json!\n{out[-800:]}"
        )
        assert proc.returncode != 0, (
            f"sequentiad -chain={chain} exited 0 instead of refusing {setting_key} in settings.json!\n{out[-800:]}"
        )
        assert "is a test-only fault injection and is refused" in out, (
            f"expected fault-injection refusal message for {setting_key} on {chain}, got:\n{out[-800:]}"
        )

    def run_test(self):
        for sw, val in (
            ("posdebugsigndelayms", 500),
            ("posdebugroundskewms", 250),
            ("posdebugsharedelayms", 100),
            ("posbyzantineequivocate", True),
            ("posgossipnobodycheck", True),
            ("posgossipstaleonce", True),
            ("posreconcilestepsperpoll", 1),
            ("posreconcilereleasedelayms", 100),
        ):
            self.check_refused(f"test_{sw}", "test", "testnet3", sw, val)

        for sw, val in (
            ("posdebugsigndelayms", 500),
            ("posreconcilestepsperpoll", 1),
            ("posreconcilereleasedelayms", 100),
        ):
            self.check_refused(
                f"sequentia_{sw}",
                "sequentia",
                "sequentia",
                sw,
                val,
                extra_cli=["-allowplaceholdergenesis=1"],
            )


if __name__ == "__main__":
    PosSettingsFaultGuardTest().main()
