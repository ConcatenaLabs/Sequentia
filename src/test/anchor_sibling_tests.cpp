// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: the producer's certified-sibling guard (AnchorCertifiedSiblingPending)
// costs the size of the anchor watcher's recovery set, not of the block index.
//
// The guard runs on every producer poll. A root can stay in the recovery set
// long after its recovery window has closed (a branch the watcher un-failed
// that then lost fork choice never reconnects, so nothing removes it), and
// answering "no" for such a root by walking the whole block index under
// cs_main costs every poll a full pass. These tests hold the guard to two
// things: it returns exactly what that walk returns, in every state, and it
// does not walk when the answer can be read off the roots.

#include <anchor.h>
#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <hash.h>
#include <policy/policy.h>
#include <pos.h>
#include <primitives/bitcoin/block.h>
#include <primitives/bitcoin/transaction.h>
#include <primitives/block.h>
#include <random.h>
#include <script/btcpayment.h>
#include <script/standard.h>
#include <streams.h>
#include <util/strencodings.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <optional>
#include <set>
#include <vector>

namespace {

using StaleSet = std::set<std::pair<uint32_t, uint256>>;

//! The guard with a full walk of the index in place of the reading of the
//! roots, and its snapshot taken as arguments: the reference
//! every state is checked against.
std::optional<uint256> ReferenceSiblingPending(ChainstateManager& chainman, const std::set<uint256>& invalidated,
                                               const StaleSet& stale, const uint256& tip_hash, int child_height)
{
    if (invalidated.empty()) return std::nullopt;
    LOCK(cs_main);
    std::vector<const CBlockIndex*> roots;
    for (const uint256& hash : invalidated) {
        const CBlockIndex* p = chainman.m_blockman.LookupBlockIndex(hash);
        if (!p || p->nHeight > child_height) continue;
        const bool failed = p->nStatus & BLOCK_FAILED_MASK;
        if (failed && !(p->nStatus & BLOCK_FAILED_ANCHOR)) continue;
        if (stale.count({p->m_anchor_height, p->m_anchor_hash})) continue;
        roots.push_back(p);
    }
    if (roots.empty()) return std::nullopt;
    const CBlockIndex* target = nullptr;
    for (const auto& [hash, p] : chainman.m_blockman.m_block_index) {
        if (p->nHeight != child_height || !p->pprev || p->pprev->GetBlockHash() != tip_hash) continue;
        for (const CBlockIndex* root : roots) {
            if (p->GetAncestor(root->nHeight) == root) { target = p; break; }
        }
        if (target) break;
    }
    if (!target) return std::nullopt;
    bool guarded = target->PosCarriesQuorum();
    if (!guarded) {
        for (const auto& [hash, p] : chainman.m_blockman.m_block_index) {
            if (p->nHeight <= child_height || !p->PosCarriesQuorum()) continue;
            if (p->GetAncestor(child_height) == target) { guarded = true; break; }
        }
    }
    if (!guarded) return std::nullopt;
    return target->GetBlockHash();
}

//! A block tree of its own inside the test chainman's index, removed again on
//! destruction. Hashes are a counter in a range no real block reaches.
class FakeTree
{
public:
    explicit FakeTree(ChainstateManager& chainman) : m_chainman(chainman) {}
    ~FakeTree()
    {
        LOCK(cs_main);
        for (CBlockIndex* p : m_blocks) {
            m_chainman.m_blockman.m_block_index.erase(p->GetBlockHash());
            delete p;
        }
    }

    CBlockIndex* Add(CBlockIndex* parent) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        const uint256 hash = ArithToUint256(arith_uint256(++m_counter) << 192);
        CBlockIndex* p = new CBlockIndex();
        auto [it, inserted] = m_chainman.m_blockman.m_block_index.emplace(hash, p);
        assert(inserted);
        p->phashBlock = &it->first;
        p->pprev = parent;
        p->nHeight = parent ? parent->nHeight + 1 : 0;
        p->m_anchor_height = (uint32_t)p->nHeight;
        p->m_anchor_hash = hash;
        p->BuildSkip();
        m_blocks.push_back(p);
        return p;
    }

    CBlockIndex* Chain(CBlockIndex* from, int length) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        for (int i = 0; i < length; ++i) from = Add(from);
        return from;
    }

    const std::vector<CBlockIndex*>& Blocks() const { return m_blocks; }

private:
    ChainstateManager& m_chainman;
    std::vector<CBlockIndex*> m_blocks;
    uint64_t m_counter{0};
};

void Certify(CBlockIndex* p, bool certified)
{
    p->m_pos_cert_known = certified;
    p->m_pos_certified = certified;
}

//! Turns on the three switches the guard requires, for one test.
struct GuardSwitches {
    bool pos{g_con_pos}, anchor{g_con_bitcoin_anchor}, validate{g_validate_anchor};
    GuardSwitches() { g_con_pos = g_con_bitcoin_anchor = g_validate_anchor = true; }
    ~GuardSwitches()
    {
        g_con_pos = pos;
        g_con_bitcoin_anchor = anchor;
        g_validate_anchor = validate;
        SetAnchorRecoveryStateForTesting({}, {});
    }
};

//! The guard's answer, checked against the reference before it is returned.
std::optional<uint256> Pending(ChainstateManager& chainman, const std::set<uint256>& invalidated,
                               const StaleSet& stale, const CBlockIndex* tip, int child_height)
{
    SetAnchorRecoveryStateForTesting(invalidated, stale);
    const uint256 tip_hash = tip->GetBlockHash();
    const auto got = AnchorCertifiedSiblingPending(chainman, tip_hash, child_height);
    const auto want = ReferenceSiblingPending(chainman, invalidated, stale, tip_hash, child_height);
    BOOST_CHECK(got == want);
    return got;
}

template <typename F>
double MicrosPerCall(int calls, F f)
{
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < calls; ++i) f();
    const auto end = std::chrono::steady_clock::now();
    return std::chrono::duration<double, std::micro>(end - start).count() / calls;
}

}  // namespace

BOOST_FIXTURE_TEST_SUITE(anchor_sibling_tests, TestingSetup)

// The states the guard exists for, each named, against the reference.
BOOST_AUTO_TEST_CASE(recovery_windows_and_steady_state)
{
    GuardSwitches on;
    ChainstateManager& chainman = *m_node.chainman;
    FakeTree tree(chainman);
    CBlockIndex *tip, *orphan, *dead, *mid;
    {
        LOCK(cs_main);
        CBlockIndex* genesis = tree.Add(nullptr);
        mid = tree.Chain(genesis, 50);
        tip = tree.Chain(mid, 50);                       // height 100
        dead = tree.Chain(mid, 3);                       // a lost branch at 51..53
        orphan = tree.Add(tip);                          // height 101, child of the tip
    }
    const int child = tip->nHeight + 1;

    // Awaiting the verdict: the orphaned, certified child of the tip is held.
    orphan->nStatus = BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR;
    Certify(orphan, true);
    BOOST_CHECK(Pending(chainman, {orphan->GetBlockHash()}, {}, tip, child) == orphan->GetBlockHash());

    // Confirmed off the parent chain: a genuine departure, never held.
    BOOST_CHECK(!Pending(chainman, {orphan->GetBlockHash()},
                         {{orphan->m_anchor_height, orphan->m_anchor_hash}}, tip, child));

    // Failed for another reason (no provenance marker): never held.
    orphan->nStatus = BLOCK_FAILED_VALID;
    BOOST_CHECK(!Pending(chainman, {orphan->GetBlockHash()}, {}, tip, child));

    // Sub-quorum child with a certified descendant: held for the descendant.
    orphan->nStatus = BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR;
    Certify(orphan, false);
    BOOST_CHECK(!Pending(chainman, {orphan->GetBlockHash()}, {}, tip, child));
    CBlockIndex* above;
    {
        LOCK(cs_main);
        above = tree.Chain(orphan, 2);
    }
    Certify(above, true);
    BOOST_CHECK(Pending(chainman, {orphan->GetBlockHash()}, {}, tip, child) == orphan->GetBlockHash());

    // Reconnecting: the root is already connected below the tip, the next
    // branch block is a clean child of the tip and still held.
    orphan->nStatus = 0;
    Certify(orphan, true);
    BOOST_CHECK(Pending(chainman, {mid->GetBlockHash()}, {}, tip, child) == orphan->GetBlockHash());

    // Steady state: the only root sits on a lost branch below the tip. It is
    // un-failed and its anchor is canonical, so it passes every filter, yet
    // no child of the tip can descend from it.
    dead->nStatus = 0;
    Certify(dead, true);
    BOOST_CHECK(!Pending(chainman, {dead->GetBlockHash()}, {}, tip, child));

    // A child height that is not the tip's next, and a tip outside the index.
    BOOST_CHECK(!Pending(chainman, {orphan->GetBlockHash()}, {}, tip, child + 1));
    SetAnchorRecoveryStateForTesting({orphan->GetBlockHash()}, {});
    BOOST_CHECK(!AnchorCertifiedSiblingPending(chainman, ArithToUint256(arith_uint256(7)), child));
}

// Random trees, random statuses, random sets and stale caches, random tips:
// the guard and the reference never disagree.
BOOST_AUTO_TEST_CASE(matches_reference_in_random_states)
{
    GuardSwitches on;
    ChainstateManager& chainman = *m_node.chainman;
    FakeTree tree(chainman);
    {
        LOCK(cs_main);
        CBlockIndex* genesis = tree.Add(nullptr);
        tree.Chain(genesis, 60);
        // Branches off random blocks, including off other branches and off
        // the tips (siblings at one height).
        for (int i = 0; i < 80; ++i) {
            const auto& blocks = tree.Blocks();
            CBlockIndex* from = blocks[InsecureRandRange(blocks.size())];
            tree.Chain(from, 1 + InsecureRandRange(6));
        }
    }
    const std::vector<CBlockIndex*> blocks = tree.Blocks();
    int held = 0, roots_seen = 0;
    for (int round = 0; round < 3000; ++round) {
        std::set<uint256> invalidated;
        StaleSet stale;
        for (CBlockIndex* p : blocks) {
            switch (InsecureRandRange(4)) {
            case 0: p->nStatus = BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR; break;
            case 1: p->nStatus = BLOCK_FAILED_VALID; break;
            case 2: p->nStatus = BLOCK_FAILED_CHILD; break;
            default: p->nStatus = 0;
            }
            Certify(p, InsecureRandRange(3) == 0);
            if (InsecureRandRange(4) == 0) stale.emplace(p->m_anchor_height, p->m_anchor_hash);
        }
        const int set_size = InsecureRandRange(6);
        for (int i = 0; i < set_size; ++i) invalidated.insert(blocks[InsecureRandRange(blocks.size())]->GetBlockHash());
        if (InsecureRandBool()) invalidated.insert(InsecureRand256());  // gone from the index
        roots_seen += !invalidated.empty();
        const CBlockIndex* tip = blocks[InsecureRandRange(blocks.size())];
        const int child = InsecureRandRange(8) == 0 ? tip->nHeight + (int)InsecureRandRange(3) : tip->nHeight + 1;
        held += Pending(chainman, invalidated, stale, tip, child).has_value();
    }
    // The rounds must reach both answers, or the comparison proves little.
    BOOST_TEST_MESSAGE("random states: " << held << " held of 3000 (" << roots_seen << " with a non-empty set)");
    BOOST_CHECK(held > 0);
    BOOST_CHECK(held < 3000);
}

// A lone root on a lost branch, as on a long-running producer: the answer is
// "not held", and getting it must not cost a walk of the index. Measured
// against the reference, which does walk it.
BOOST_AUTO_TEST_CASE(steady_state_root_does_not_walk_the_index)
{
    GuardSwitches on;
    ChainstateManager& chainman = *m_node.chainman;
    for (const int length : {2000, 20000, 100000}) {
        FakeTree tree(chainman);
        CBlockIndex *tip, *dead;
        {
            LOCK(cs_main);
            CBlockIndex* genesis = tree.Add(nullptr);
            CBlockIndex* fork = tree.Chain(genesis, length / 2);
            tip = tree.Chain(fork, length / 2);
            dead = tree.Chain(fork, 2);
        }
        Certify(dead, true);
        const std::set<uint256> invalidated{dead->GetBlockHash()};
        SetAnchorRecoveryStateForTesting(invalidated, {});
        const uint256 tip_hash = tip->GetBlockHash();
        const int child = tip->nHeight + 1;
        BOOST_CHECK(!AnchorCertifiedSiblingPending(chainman, tip_hash, child));
        BOOST_CHECK(!ReferenceSiblingPending(chainman, invalidated, {}, tip_hash, child));
        // Best of three, so one scheduler hiccup does not decide the ratio.
        double guard = 1e18, reference = 1e18;
        for (int i = 0; i < 3; ++i) {
            guard = std::min(guard, MicrosPerCall(200, [&] { AnchorCertifiedSiblingPending(chainman, tip_hash, child); }));
            reference = std::min(reference, MicrosPerCall(20, [&] { ReferenceSiblingPending(chainman, invalidated, {}, tip_hash, child); }));
        }
        BOOST_TEST_MESSAGE("index of " << length << " blocks: guard " << guard << " us/call, full walk " << reference << " us/call");
        // The walk grows with the index and the guard does not; at this size
        // the gap is three orders of magnitude, so a factor of 20 is a margin
        // that only a walk can fail.
        if (length == 100000) BOOST_CHECK_MESSAGE(guard * 20 < reference,
                                                  "the guard costs " << guard << " us against the walk's " << reference);
    }
}

BOOST_AUTO_TEST_CASE(btcpay_early_post_activation_and_rollback_snapshot_lifecycle)
{
    ChainstateManager& chainman = *m_node.chainman;
    CChainState& cs = chainman.ActiveChainstate();
    Consensus::Params& mutable_consensus = const_cast<Consensus::Params&>(cs.m_params.GetConsensus());
    const int saved_btcpay_h = mutable_consensus.btc_payment_height;
    const uint256 saved_btcpay_gen = mutable_consensus.btc_payment_chain_genesis;
    const bool saved_require_std = fRequireStandard;
    const CAsset saved_policy_asset = ::policyAsset;
    mutable_consensus.btc_payment_height = 2;
    mutable_consensus.btc_payment_chain_genesis.SetNull();
    fRequireStandard = false;
    ::policyAsset = mutable_consensus.pegged_asset;
    const CAsset& asset = mutable_consensus.pegged_asset;

    auto set_tip_and_coins = [&](CBlockIndex* new_tip) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        cs.m_chain.SetTip(new_tip);
        cs.CoinsTip().SetBestBlock(new_tip->GetBlockHash());
    };

    CBlockIndex* orig_tip = nullptr;
    uint32_t orig_anchor_h = 0;
    CBlockIndex* active_h1 = nullptr;
    {
        LOCK(cs_main);
        orig_tip = cs.m_chain.Tip();
        BOOST_REQUIRE(orig_tip != nullptr);
        orig_anchor_h = orig_tip->m_anchor_height;
        orig_tip->m_anchor_height = 100;
        active_h1 = new CBlockIndex();
        const uint256 h1_hash = InsecureRand256();
        auto [it, inserted] = chainman.m_blockman.m_block_index.emplace(h1_hash, active_h1);
        BOOST_REQUIRE(inserted);
        active_h1->phashBlock = &it->first;
        active_h1->pprev = orig_tip;
        active_h1->nHeight = 1;
        active_h1->nTime = orig_tip->nTime + 60;
        active_h1->m_anchor_height = 100;
        active_h1->m_anchor_hash = orig_tip->m_anchor_hash;
        active_h1->BuildSkip();
    }

    std::vector<COutPoint> added_coins;
    struct RestoreAll {
        ChainstateManager* cm;
        CChainState* chainstate;
        Consensus::Params* cons;
        int orig_btcpay_h;
        uint256 orig_btcpay_gen;
        bool orig_std;
        CAsset orig_asset;
        CBlockIndex* orig;
        uint32_t orig_anc;
        CBlockIndex* h1;
        uint256 h1_hash;
        std::vector<COutPoint>* coins;
        ~RestoreAll()
        {
            SetMainchainValidatedTipForTesting(uint256(), -1, uint256());
            {
                LOCK(cs_main);
                for (const COutPoint& op : *coins) {
                    Coin spent;
                    chainstate->CoinsTip().SpendCoin(op, &spent);
                }
                orig->m_anchor_height = orig_anc;
                chainstate->m_chain.SetTip(orig);
                chainstate->CoinsTip().SetBestBlock(orig->GetBlockHash());
                cm->m_blockman.m_block_index.erase(h1_hash);
                delete h1;
            }
            BtcPaymentReattachTick(*cm); // resets early set while below activation height (0 + 1 < 2)
            cons->btc_payment_height = orig_btcpay_h;
            cons->btc_payment_chain_genesis = orig_btcpay_gen;
            fRequireStandard = orig_std;
            ::policyAsset = orig_asset;
        }
    } restore_all{&chainman, &cs, &mutable_consensus, saved_btcpay_h, saved_btcpay_gen,
                  saved_require_std, saved_policy_asset, orig_tip, orig_anchor_h,
                  active_h1, active_h1->GetBlockHash(), &added_coins};

    const CScript leaf_script = CScript() << OP_INSPECTBTCPAYMENT << OP_2DROP << OP_TRUE;
    const XOnlyPubKey internal_key{ParseHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
    TaprootBuilder tr_builder;
    tr_builder.Add(0, leaf_script, TAPROOT_LEAF_TAPSCRIPT);
    tr_builder.Finalize(internal_key);
    const CScript tr_spk = GetScriptForDestination(tr_builder.GetOutput());
    const auto spend_data = tr_builder.GetSpendData();
    const std::vector<unsigned char> control_block = *spend_data.scripts.at({leaf_script, TAPROOT_LEAF_TAPSCRIPT}).begin();

    auto make_early_claim_for_height = [&](uint32_t target_btc_height,
                                           uint32_t coin_anchor_height,
                                           uint32_t nonce,
                                           uint256& target_btc_hash_out) -> CTransactionRef {
        Sidechain::Bitcoin::CMutableTransaction btc_mtx;
        btc_mtx.nVersion = 2;
        btc_mtx.vin.emplace_back(Sidechain::Bitcoin::COutPoint(InsecureRand256(), 0));
        btc_mtx.vout.emplace_back(10000, CScript() << OP_TRUE);
        CDataStream ss_pay(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
        ss_pay << btc_mtx;
        const std::vector<unsigned char> pay_stripped(UCharCast(ss_pay.data()), UCharCast(ss_pay.data() + ss_pay.size()));

        const std::vector<unsigned char> fake_cb{'c', 'b', '0', '1'};
        uint256 cb_sha256;
        CSHA256().Write(fake_cb.data(), fake_cb.size()).Finalize(cb_sha256.begin());
        const uint256 leaf0 = Hash(fake_cb);
        const uint256 leaf1 = Hash(pay_stripped);
        const std::vector<uint256> leaves{leaf0, leaf1};

        Sidechain::Bitcoin::CBlockHeader btc_hdr;
        btc_hdr.nVersion = 0x20000000;
        btc_hdr.hashPrevBlock = InsecureRand256();
        btc_hdr.hashMerkleRoot = Hash(leaf0, leaf1);
        btc_hdr.nTime = 1700000000 + nonce;
        btc_hdr.nBits = 0x207fffff;
        btc_hdr.nNonce = nonce;
        target_btc_hash_out = btc_hdr.GetHash();

        const std::vector<unsigned char> rec = BtcPayment::BuildPaymentRecord(
            target_btc_height,
            coin_anchor_height,
            btc_hdr,
            cb_sha256,
            /*index=*/1,
            BtcPayment::MerkleBranch(leaves, 1),
            BtcPayment::MerkleBranch(leaves, 0),
            /*links=*/{},
            pay_stripped);

        const COutPoint prevout(InsecureRand256(), 0);
        {
            LOCK(cs_main);
            cs.CoinsTip().AddCoin(prevout, Coin(CTxOut(asset, 100000, tr_spk), /*nHeightIn=*/0, /*fCoinBaseIn=*/false), false);
        }
        added_coins.push_back(prevout);

        CMutableTransaction claim;
        claim.nVersion = 2;
        claim.vin.emplace_back(prevout);
        claim.vout.emplace_back(asset, 80000, tr_spk);
        claim.vout.emplace_back(asset, 10000, CScript());
        claim.witness.vtxinwit.resize(1);
        claim.witness.vtxinwit[0].scriptWitness.stack = {
            std::vector<unsigned char>(leaf_script.begin(), leaf_script.end()),
            control_block,
        };
        claim.witness.vtxinwit[0].m_pegin_witness.stack = {rec};
        return MakeTransactionRef(std::move(claim));
    };

    // Enable early set while below activation (genesis height 0 -> next_height 1 < 2): view stays -1.
    BtcPaymentReattachTick(chainman);
    uint256 hash_101;
    CTransactionRef claim_101 = make_early_claim_for_height(/*target_btc_height=*/101, /*coin_anchor_height=*/100, /*nonce=*/1, hash_101);
    BtcPayEarlyNoteMainchainTip(chainman, /*count=*/101, hash_101, uint256(), /*extension=*/false);
    BOOST_REQUIRE_EQUAL(BtcPayEarlyUsage().bitcoin_view, -1);

    // Move Sequentia active tip to height 1 (next_height = 2 >= 2, rule activates!) with stationary Bitcoin tip.
    {
        LOCK(cs_main);
        set_tip_and_coins(active_h1);
    }

    // 1a. Unseeded startup / -validateanchor=0 (MainchainValidatedTip() == std::nullopt, snapshot_count == -1):
    // an in-window peer-offered early claim MUST be admitted as HELD_UNVERIFIED and wake btcpayattach!
    SetMainchainValidatedTipForTesting(uint256(), -1, uint256());
    g_btcpay_attach_wake = false;
    {
        LOCK(cs_main);
        const BtcPayEarlyOutcome out_unseeded = BtcPayEarlyOffer(cs, claim_101, /*max_fee_value=*/0, /*source=*/6);
        BOOST_CHECK(out_unseeded == BtcPayEarlyOutcome::HELD_UNVERIFIED);
    }
    BOOST_CHECK(g_btcpay_attach_wake.load());

    // Reset early set via pre-activation tick, then test 1b: watcher observed (101, hash_101) BEFORE activation
    // and Bitcoin tip remained stationary across activation -> MainchainValidatedTip() seeds at 0 RPCs and admits as HELD!
    {
        LOCK(cs_main);
        set_tip_and_coins(orig_tip);
    }
    BtcPaymentReattachTick(chainman);
    {
        LOCK(cs_main);
        set_tip_and_coins(active_h1);
    }
    SetMainchainValidatedTipForTesting(hash_101, /*validated_height=*/101, hash_101);
    BOOST_REQUIRE(MainchainValidatedTip().has_value());
    {
        LOCK(cs_main);
        const BtcPayEarlyOutcome out_seeded = BtcPayEarlyOffer(cs, claim_101, /*max_fee_value=*/0, /*source=*/7);
        BOOST_CHECK(out_seeded == BtcPayEarlyOutcome::HELD);
    }
    BOOST_CHECK_EQUAL(BtcPayEarlyUsage().bitcoin_view, 101);
    BOOST_CHECK(BtcPayEarlySnapshotHashAtForTesting(101) == hash_101);

    // 2. Failed watcher height lookup on a new best tip (g_last_mainchain_tip moved to hash_102 while
    // getblockheader failed so g_last_btc_tip_height == 101 still belongs to hash_101):
    // MainchainValidatedTip() MUST return std::nullopt (never pairing 101 with hash_102!), and an
    // unclassified non-extension tip move MUST clear the stale snapshot without corrupting height 101!
    {
        LOCK(cs_main);
        set_tip_and_coins(orig_tip);
    }
    BtcPaymentReattachTick(chainman);
    {
        LOCK(cs_main);
        set_tip_and_coins(active_h1);
    }
    BtcPayEarlyNoteMainchainTip(chainman, /*count=*/101, hash_101, uint256(), /*extension=*/false);
    BOOST_REQUIRE(BtcPayEarlySnapshotHashAtForTesting(101) == hash_101);
    const uint256 hash_102 = InsecureRand256();
    SetMainchainValidatedTipForTesting(hash_102, /*validated_height=*/101, hash_101);
    BOOST_CHECK(!MainchainValidatedTip().has_value());
    BtcPayEarlyNoteUnclassifiedTipMove(hash_101, /*extension=*/false);
    BOOST_CHECK_EQUAL(BtcPayEarlyUsage().bitcoin_view, -1);
    BOOST_CHECK(!BtcPayEarlySnapshotHashAtForTesting(101).has_value());
    SetMainchainValidatedTipForTesting(uint256(), -1, uint256());

    // 3. Sequentia anchor-floor rollback (tip->m_anchor_height drops from 105 to 103 while Bitcoin tip
    // remains stationary at 105): offering a peer claim for height 104 MUST reconcile floor and hold it!
    {
        LOCK(cs_main);
        active_h1->m_anchor_height = 105;
    }
    const uint256 hash_105 = InsecureRand256();
    BtcPayEarlyNoteMainchainTip(chainman, /*count=*/105, hash_105, uint256(), /*extension=*/false);
    BOOST_REQUIRE_EQUAL(BtcPayEarlyUsage().bitcoin_view, 105);

    uint256 hash_104;
    CTransactionRef claim_104 = make_early_claim_for_height(/*target_btc_height=*/104, /*coin_anchor_height=*/100, /*nonce=*/2, hash_104);
    {
        LOCK(cs_main);
        active_h1->m_anchor_height = 103;
        const BtcPayEarlyOutcome out2 = BtcPayEarlyOffer(cs, claim_104, /*max_fee_value=*/0, /*source=*/8);
        BOOST_CHECK(out2 == BtcPayEarlyOutcome::HELD_UNVERIFIED);
    }
}

BOOST_AUTO_TEST_SUITE_END()
