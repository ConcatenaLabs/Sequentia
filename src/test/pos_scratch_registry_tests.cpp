// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Finality reconciliation judges a rival branch's certificates on a scratch
// copy of the stake registry (StakeRegistry::CopyStateFrom, installed through
// StakeRegistry::t_scratch). A copy that drops any part of the state gives a
// wrong committee or a wrong key on the scratch side only, where no other test
// would see it. These cases compare everything the registry answers, on a
// state that holds every kind of entry, including a staker whose key a newer
// registration replaced (possible only from pos_stake_auth_height) and one
// registered once.

#include <pos.h>

#include <key.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <undo.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {
struct ScratchRegistrySetup : public BasicTestingSetup {
    const bool m_public{g_pos_public_committee};
    const int m_size{g_pos_committee_size};
    ScratchRegistrySetup()
    {
        g_pos_public_committee = true;
        g_pos_committee_size = 4;
    }
    ~ScratchRegistrySetup()
    {
        StakeRegistry::t_scratch = nullptr;
        g_pos_public_committee = m_public;
        g_pos_committee_size = m_size;
    }
};

CPubKey NewKey()
{
    CKey k;
    k.MakeNewKey(true);
    return k.GetPubKey();
}

std::vector<unsigned char> Bls(unsigned char fill) { return std::vector<unsigned char>(48, fill); }

const std::vector<int> HEIGHTS{0, 5, 8, 10, 12, 15, 20, 40, 50, 70, 90, 200};

//! Everything a registry answers about `keys`, at every height in HEIGHTS.
std::string Snapshot(const StakeRegistry& reg, const std::vector<CPubKey>& keys)
{
    std::string s;
    for (const auto& [k, w] : reg.Weights()) s += strprintf("W %s %d\n", HexStr(k), w);
    for (const auto& [k, w] : reg.ControllerWeights()) s += strprintf("CW %s %d\n", HexStr(k), w);
    for (const auto& [c, sg] : reg.Delegations()) s += strprintf("D %s %s\n", HexStr(c), HexStr(sg));
    for (const auto& [k, m] : reg.Payouts()) {
        for (const auto& [h, p] : m) s += strprintf("P %s %d %d %d %s\n", HexStr(k), h, (int)p.mode, p.commission_bp, HexStr(p.script));
    }
    for (const auto& [c, records] : reg.DelegationRecords()) {
        for (const auto& [out, r] : records) s += strprintf("DR %s %s %s %d\n", HexStr(c), out.ToString(), HexStr(r.signer), r.height);
    }
    for (const auto& [k, by_activation] : reg.PayoutRecords()) {
        for (const auto& [h, records] : by_activation) {
            for (const auto& [out, p] : records) s += strprintf("PR %s %d %s %d\n", HexStr(k), h, out.ToString(), (int)p.mode);
        }
    }
    for (const CPubKey& k : keys) {
        s += strprintf("K %s bls=%s cfg=%s has=%d utxo=%d signer=%s deleg=%d\n", HexStr(k), HexStr(reg.GetBls(k)),
                       HexStr(reg.GetConfigBls(k)), reg.HasBls(k), reg.GetUtxoWeight(k), HexStr(reg.SignerFor(k)),
                       reg.HasDelegation(k));
        // Every registering height left out in turn: which key the rest would give.
        for (int h : HEIGHTS) s += strprintf("  without %d: %s\n", h, HexStr(reg.GetBlsWithout(k, {{h, 1}})));
        for (const auto& [out, pot] : reg.PotsFor(k)) {
            s += strprintf("  pot %s %d %d %d\n", out.ToString(), pot.value, pot.height, pot.coinbase);
        }
        for (int h : HEIGHTS) {
            s += strprintf("  before %d: %d", h, reg.WeightBefore(k, h));
            for (const auto& [c, w] : reg.ParticipantsBefore(k, h)) s += strprintf(" %s:%d", HexStr(c), w);
            s += "\n";
        }
    }
    const uint256 seed = uint256S("0x2a");
    for (int h : HEIGHTS) {
        const PosCommitteeSeats c = PosPublicCommitteeSeats(reg, seed, h);
        s += strprintf("H %d quorum=%d total=%d", h, PosSlotQuorumAt(reg, h), c.total);
        for (size_t i = 0; i < c.members.size(); ++i) s += strprintf(" %s:%d", HexStr(c.members[i]), c.seats[i]);
        s += "\n";
    }
    return s;
}

CTxOut Stake(const CPubKey& p, CAmount amount, const std::vector<unsigned char>& bls)
{
    return CTxOut(CConfidentialAsset(::policyAsset), CConfidentialValue(amount),
                  BuildStakeScript(p, 100, bls, std::vector<unsigned char>(96, bls.empty() ? 0 : bls[0])));
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_scratch_registry_tests, ScratchRegistrySetup)

BOOST_AUTO_TEST_CASE(scratch_copy_answers_as_its_source_and_stays_apart)
{
    StakeRegistry src;
    const CPubKey cfg = NewKey(), rotated = NewKey(), once = NewKey(), deleg = NewKey(), plain = NewKey();
    const std::vector<CPubKey> keys{cfg, rotated, once, deleg, plain};

    // A configured staker with its configured key.
    src.SetStake(cfg, 1000);
    src.SetBls(cfg, Bls(0x01));
    // A key registered at height 10, replaced by a newer registration at 50
    // (above the staking rule's height): the newest is in force.
    src.AddUtxoStake(rotated, 600, Bls(0x02), 10);
    src.AddUtxoStake(rotated, 400, Bls(0x03), 50);
    // A key registered once, below the height, in two outputs of one height.
    src.AddUtxoStake(once, 500, Bls(0x04), 8);
    src.AddUtxoStake(once, 500, Bls(0x04), 8);
    // A controller delegating to `once`, and stake with no key.
    src.AddUtxoStake(deleg, 300, {}, 12);
    src.AddUtxoDelegation(COutPoint(uint256S("0x78"), 0), deleg, once, 15);
    src.AddUtxoStake(plain, 200, {}, 3);
    PosPayoutPolicy policy;
    policy.mode = PosPayoutMode::LOTTERY;
    policy.activation = 60;
    policy.commission_bp = 250;
    src.AddUtxoPayout(COutPoint(uint256S("0x79"), 0), once, policy);
    src.AddUtxoPot(once, COutPoint(uint256S("0x77"), 3), CAsset(), 9000, 44, false);

    // The registry really holds a replaced key: the scratch copy must too.
    BOOST_CHECK(src.GetBls(rotated) == Bls(0x03));
    BOOST_CHECK(src.GetBlsWithout(rotated, {{50, 1}}) == Bls(0x02));

    const std::string before = Snapshot(src, keys);
    BOOST_TEST_MESSAGE(before);
    // Three of the five hold a BLS key, so the committee is those three.
    BOOST_CHECK_EQUAL(PosPublicCommitteeSeats(src, uint256S("0x2a"), 200).total, 3);
    StakeRegistry copy;
    copy.CopyStateFrom(src);
    BOOST_CHECK_EQUAL(Snapshot(copy, keys), before);
    BOOST_CHECK(copy.ElectionVersion() != src.ElectionVersion());

    // Connect a block on the copy, as the walk does (t_scratch): a third key for
    // `rotated` and a new staker. Then disconnect it.
    const CPubKey fresh = NewKey();
    CMutableTransaction tx;
    tx.vin.emplace_back();
    tx.vout.push_back(Stake(rotated, 100, Bls(0x05)));
    tx.vout.push_back(Stake(fresh, 700, Bls(0x06)));
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back();
    coinbase.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(0), CScript() << OP_TRUE);
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(coinbase));
    block.vtx.push_back(MakeTransactionRef(tx));
    CBlockUndo undo;
    undo.vtxundo.emplace_back();

    StakeRegistry::t_scratch = &copy;
    BOOST_CHECK(&StakeRegistry::GetInstance() == &copy);
    PosApplyBlockStake(block, undo, 90);
    StakeRegistry::t_scratch = nullptr;
    BOOST_CHECK(copy.GetBls(rotated) == Bls(0x05));
    BOOST_CHECK(copy.HasBls(fresh));
    BOOST_CHECK_EQUAL(Snapshot(src, keys), before);
    BOOST_CHECK(!src.HasBls(fresh));

    StakeRegistry::t_scratch = &copy;
    PosRevertBlockStake(block, undo, 90);
    StakeRegistry::t_scratch = nullptr;
    BOOST_CHECK_EQUAL(Snapshot(copy, keys), before);
    BOOST_CHECK(!copy.HasBls(fresh));
    BOOST_CHECK_EQUAL(Snapshot(src, keys), before);

    // A copy taken while a scratch copy is installed elsewhere reads the source
    // it is given, never the installed one.
    StakeRegistry other;
    StakeRegistry::t_scratch = &other;
    StakeRegistry copy2;
    copy2.CopyStateFrom(src);
    StakeRegistry::t_scratch = nullptr;
    BOOST_CHECK_EQUAL(Snapshot(copy2, keys), before);
}

BOOST_AUTO_TEST_SUITE_END()
