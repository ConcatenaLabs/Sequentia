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
#include <policy/btcpaywait.h>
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
#include <util/string.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#ifndef WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <univalue.h>
#include <util/system.h>
#include <util/time.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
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

#ifndef WIN32
namespace {
class LocalMockMainchainRpc
{
public:
    using Handler = std::function<UniValue(const std::string& method, const UniValue& params)>;

    explicit LocalMockMainchainRpc(Handler handler) : m_handler(std::move(handler))
    {
        m_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        BOOST_REQUIRE_GE(m_listen_fd, 0);
        int reuse = 1;
        setsockopt(m_listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        BOOST_REQUIRE_EQUAL(bind(m_listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
        BOOST_REQUIRE_EQUAL(listen(m_listen_fd, 32), 0);
        socklen_t len = sizeof(addr);
        BOOST_REQUIRE_EQUAL(getsockname(m_listen_fd, reinterpret_cast<sockaddr*>(&addr), &len), 0);
        m_port = ntohs(addr.sin_port);
        m_thread = std::thread([this] { ServeLoop(); });
    }

    ~LocalMockMainchainRpc()
    {
        m_stop.store(true);
        const int wake_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (wake_fd >= 0) {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(m_port);
            (void)connect(wake_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            close(wake_fd);
        }
        if (m_thread.joinable()) m_thread.join();
        if (m_listen_fd >= 0) close(m_listen_fd);
    }

    uint16_t Port() const { return m_port; }

    void SetHandler(Handler h)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_handler = std::move(h);
    }

private:
    static size_t ParseContentLength(const std::string& headers)
    {
        const std::string lower = ToLower(headers);
        const std::string key = "content-length:";
        const size_t pos = lower.find(key);
        if (pos == std::string::npos) return 0;
        size_t i = pos + key.size();
        while (i < lower.size() && (lower[i] == ' ' || lower[i] == '\t')) ++i;
        size_t end = i;
        while (end < lower.size() && IsDigit(lower[end])) ++end;
        if (end == i) return 0;
        uint64_t length;
        if (!ParseUInt64(lower.substr(i, end - i), &length)) throw std::out_of_range("Content-Length");
        return static_cast<size_t>(length);
    }

    UniValue DispatchOne(const UniValue& req)
    {
        Handler h;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            h = m_handler;
        }
        const UniValue& m = find_value(req, "method");
        const UniValue& p = find_value(req, "params");
        UniValue reply = h ? h(m.isStr() ? m.get_str() : "", p) : UniValue(UniValue::VOBJ);
        if (!reply.isObject()) {
            UniValue wrap(UniValue::VOBJ);
            wrap.pushKV("result", reply);
            wrap.pushKV("error", NullUniValue);
            reply = std::move(wrap);
        }
        reply.pushKV("id", find_value(req, "id"));
        return reply;
    }

    void ServeLoop()
    {
        while (!m_stop.load()) {
            sockaddr_in peer{};
            socklen_t plen = sizeof(peer);
            const int conn = accept(m_listen_fd, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (conn < 0) continue;
            if (m_stop.load()) {
                close(conn);
                break;
            }
            std::string raw;
            size_t header_end = std::string::npos;
            size_t content_len = 0;
            char buf[4096];
            while (true) {
                const ssize_t n = recv(conn, buf, sizeof(buf), 0);
                if (n <= 0) break;
                raw.append(buf, (size_t)n);
                if (header_end == std::string::npos) {
                    const size_t pos = raw.find("\r\n\r\n");
                    if (pos != std::string::npos) {
                        header_end = pos + 4;
                        content_len = ParseContentLength(raw.substr(0, pos));
                    }
                }
                if (header_end != std::string::npos && raw.size() >= header_end + content_len) break;
            }
            if (header_end != std::string::npos && raw.size() >= header_end + content_len) {
                const std::string body = raw.substr(header_end, content_len);
                UniValue req;
                UniValue out;
                if (req.read(body)) {
                    if (req.isArray()) {
                        UniValue arr(UniValue::VARR);
                        for (size_t i = 0; i < req.size(); ++i) arr.push_back(DispatchOne(req[i]));
                        out = std::move(arr);
                    } else if (req.isObject()) {
                        out = DispatchOne(req);
                    }
                }
                const std::string payload = out.write();
                const std::string resp =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " +
                    ToString(payload.size()) + "\r\n\r\n" + payload;
                size_t sent = 0;
                while (sent < resp.size()) {
                    const ssize_t w = send(conn, resp.data() + sent, resp.size() - sent, 0);
                    if (w <= 0) break;
                    sent += (size_t)w;
                }
            }
            close(conn);
        }
    }

    int m_listen_fd{-1};
    uint16_t m_port{0};
    std::atomic<bool> m_stop{false};
    std::mutex m_mutex;
    Handler m_handler;
    std::thread m_thread;
};

UniValue MakeRpcResult(const UniValue& res)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("result", res);
    o.pushKV("error", NullUniValue);
    return o;
}

UniValue MakeRpcError(int code, const std::string& msg)
{
    UniValue err(UniValue::VOBJ);
    err.pushKV("code", code);
    err.pushKV("message", msg);
    UniValue o(UniValue::VOBJ);
    o.pushKV("result", NullUniValue);
    o.pushKV("error", err);
    return o;
}
} // namespace

BOOST_AUTO_TEST_CASE(btcpay_early_interleaved_single_height_read_and_offer_tip_move_guard)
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
    LocalMockMainchainRpc mock_rpc([](const std::string&, const UniValue&) {
        return MakeRpcError(-28, "unconfigured");
    });
    gArgs.ForceSetArg("-mainchainrpchost", "127.0.0.1");
    gArgs.ForceSetArg("-mainchainrpcport", ToString(mock_rpc.Port()));
    gArgs.ForceSetArg("-mainchainrpcuser", "testuser");
    gArgs.ForceSetArg("-mainchainrpcpassword", "testpass");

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
            BtcPaymentReattachTick(*cm);
            cons->btc_payment_height = orig_btcpay_h;
            cons->btc_payment_chain_genesis = orig_btcpay_gen;
            fRequireStandard = orig_std;
            ::policyAsset = orig_asset;
            gArgs.ForceSetArg("-mainchainrpcport", "1");
        }
    } restore_all{&chainman, &cs, &mutable_consensus, saved_btcpay_h, saved_btcpay_gen,
                  saved_require_std, saved_policy_asset, orig_tip, orig_anchor_h,
                  active_h1, active_h1->GetBlockHash(), &added_coins};

    // Enable early set and move Sequentia tip to height 1 (next_height = 2 >= 2, rule active; tip_anchor = 100).
    BtcPaymentReattachTick(chainman);
    {
        LOCK(cs_main);
        cs.m_chain.SetTip(active_h1);
        cs.CoinsTip().SetBestBlock(active_h1->GetBlockHash());
    }

    // 1. Interleaved watcher publication during a single-height BtcPayEarlyReadBitcoin (from == count == 101):
    // BtcPayEarlyReadBitcoin reads count=101 and stale_branch_a, while mid-read the watcher publishes newer_branch_b!
    // The stale single-height read MUST NOT overwrite newer_branch_b!
    const uint256 stale_branch_a = InsecureRand256();
    const uint256 newer_branch_b = InsecureRand256();
    std::atomic<bool> injected_watcher{false};
    mock_rpc.SetHandler([&](const std::string& method, const UniValue&) -> UniValue {
        if (method == "getblockcount") {
            return MakeRpcResult(UniValue(101));
        }
        if (method == "getblockhash") {
            if (!injected_watcher.exchange(true)) {
                BtcPayEarlyNoteMainchainTip(chainman, /*count=*/101, newer_branch_b, uint256(), /*extension=*/false);
            }
            return MakeRpcResult(UniValue(stale_branch_a.GetHex()));
        }
        return MakeRpcError(-32601, "unknown");
    });
    BtcPayEarlyReadBitcoin(chainman);
    BOOST_REQUIRE(injected_watcher.load());
    BOOST_CHECK(BtcPayEarlySnapshotHashAtForTesting(101) == newer_branch_b);

    // 2. Tip-move invalidation during BtcPayEarlyOffer (between pre-test snapshot check and post-BtcPayEarlyTest re-lock):
    // Build a slow Tapscript leaf (1,800 OP_SHA256 iterations) so BtcPayEarlyTest reliably overlaps an unclassified tip move!
    CScript slow_leaf;
    slow_leaf << std::vector<unsigned char>(32, 0x42);
    for (int i = 0; i < 1800; ++i) slow_leaf << OP_SHA256;
    slow_leaf << OP_DROP << OP_INSPECTBTCPAYMENT << OP_2DROP << OP_TRUE;
    const XOnlyPubKey internal_key{ParseHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
    TaprootBuilder tr_builder;
    tr_builder.Add(0, slow_leaf, TAPROOT_LEAF_TAPSCRIPT);
    tr_builder.Finalize(internal_key);
    const CScript tr_spk = GetScriptForDestination(tr_builder.GetOutput());
    const auto spend_data = tr_builder.GetSpendData();
    const std::vector<unsigned char> control_block = *spend_data.scripts.at({slow_leaf, TAPROOT_LEAF_TAPSCRIPT}).begin();

    Sidechain::Bitcoin::CMutableTransaction btc_mtx;
    btc_mtx.nVersion = 2;
    btc_mtx.vin.emplace_back(Sidechain::Bitcoin::COutPoint(InsecureRand256(), 0));
    btc_mtx.vout.emplace_back(10000, CScript() << OP_TRUE);
    CDataStream ss_pay(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
    ss_pay << btc_mtx;
    const std::vector<unsigned char> pay_stripped(UCharCast(ss_pay.data()), UCharCast(ss_pay.data() + ss_pay.size()));
    const std::vector<unsigned char> fake_cb{'c', 'b', '9', '9'};
    uint256 cb_sha256;
    CSHA256().Write(fake_cb.data(), fake_cb.size()).Finalize(cb_sha256.begin());
    const uint256 leaf0 = Hash(fake_cb);
    const uint256 leaf1 = Hash(pay_stripped);
    const std::vector<uint256> leaves{leaf0, leaf1};

    Sidechain::Bitcoin::CBlockHeader btc_hdr;
    btc_hdr.nVersion = 0x20000000;
    btc_hdr.hashPrevBlock = InsecureRand256();
    btc_hdr.hashMerkleRoot = Hash(leaf0, leaf1);
    btc_hdr.nTime = 1700000500;
    btc_hdr.nBits = 0x207fffff;
    btc_hdr.nNonce = 77;
    const uint256 hash_101 = btc_hdr.GetHash();
    const std::vector<unsigned char> rec = BtcPayment::BuildPaymentRecord(
        /*target_height=*/101, /*coin_anchor_height=*/100, btc_hdr, cb_sha256, /*index=*/1,
        BtcPayment::MerkleBranch(leaves, 1), BtcPayment::MerkleBranch(leaves, 0), {}, pay_stripped);

    const COutPoint prevout(InsecureRand256(), 0);
    {
        LOCK(cs_main);
        cs.CoinsTip().AddCoin(prevout, Coin(CTxOut(asset, 100000, tr_spk), 0, false), false);
    }
    added_coins.push_back(prevout);

    CMutableTransaction claim_mtx;
    claim_mtx.nVersion = 2;
    claim_mtx.vin.emplace_back(prevout);
    claim_mtx.vout.emplace_back(asset, 80000, tr_spk);
    claim_mtx.vout.emplace_back(asset, 10000, CScript());
    claim_mtx.witness.vtxinwit.resize(1);
    claim_mtx.witness.vtxinwit[0].scriptWitness.stack = {
        std::vector<unsigned char>(slow_leaf.begin(), slow_leaf.end()),
        control_block,
    };
    claim_mtx.witness.vtxinwit[0].m_pegin_witness.stack = {rec};
    const CTransactionRef slow_claim = MakeTransactionRef(std::move(claim_mtx));

    // Reset early set, then seed both MainchainValidatedTip and g_btcpay_btc_snapshot with (101, hash_101).
    {
        LOCK(cs_main);
        cs.m_chain.SetTip(orig_tip);
        cs.CoinsTip().SetBestBlock(orig_tip->GetBlockHash());
    }
    BtcPaymentReattachTick(chainman);
    {
        LOCK(cs_main);
        cs.m_chain.SetTip(active_h1);
        cs.CoinsTip().SetBestBlock(active_h1->GetBlockHash());
    }
    SetMainchainValidatedTipForTesting(hash_101, 101, hash_101);
    BtcPayEarlyNoteMainchainTip(chainman, 101, hash_101, uint256(), /*extension=*/false);
    BOOST_REQUIRE_EQUAL(BtcPayEarlyUsage().bitcoin_view, 101);

    std::atomic<bool> mover_holds_mp{false};
    std::atomic<bool> offer_entering{false};
    const uint256 hash_102_unclassified = InsecureRand256();
    CTxMemPool* mp = cs.GetMempool();
    BOOST_REQUIRE(mp != nullptr);
    std::thread mover([&] {
        WAIT_LOCK(mp->cs, mplock);
        mover_holds_mp.store(true, std::memory_order_release);
        while (!offer_entering.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        // Hold mp->cs briefly so BtcPayEarlyOffer finishes its pre-test snapshot check and pauses
        // at BtcPayEarlyTest's mempool lock before re-acquiring g_btcpay_early_mutex.
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        SetMainchainValidatedTipForTesting(hash_102_unclassified, 101, hash_101);
        BtcPayEarlyNoteUnclassifiedTipMove(hash_101, /*extension=*/false);
    });
    while (!mover_holds_mp.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    BtcPayEarlyOutcome offer_out = BtcPayEarlyOutcome::NOT_EARLY;
    {
        LOCK(cs_main);
        offer_entering.store(true, std::memory_order_release);
        offer_out = BtcPayEarlyOffer(cs, slow_claim, /*max_fee_value=*/0, /*source=*/9);
    }
    mover.join();

    // The intervening unclassified tip move MUST NOT be overwritten with stale (101, hash_101):
    // snapshot view must remain -1 and the claim must only be admitted as HELD_UNVERIFIED!
    BOOST_CHECK_EQUAL(BtcPayEarlyUsage().bitcoin_view, -1);
    BOOST_CHECK(!BtcPayEarlySnapshotHashAtForTesting(101).has_value());
    BOOST_CHECK(offer_out == BtcPayEarlyOutcome::HELD_UNVERIFIED);
}

BOOST_AUTO_TEST_CASE(anchor_watch_incomplete_checkpoint_scan_retries_on_quiet_tick)
{
    ChainstateManager& chainman = *m_node.chainman;
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    g_con_bitcoin_anchor = true;
    g_validate_anchor = true;
    g_con_pos = true;

    Sidechain::Bitcoin::CBlock btc_blk;
    btc_blk.nVersion = 0x20000000;
    btc_blk.hashPrevBlock = InsecureRand256();
    btc_blk.nTime = 1700010000;
    btc_blk.nBits = 0x207fffff;
    btc_blk.nNonce = 42;
    const uint256 ckpt_seq_hash = InsecureRand256();
    const std::vector<unsigned char> ckpt_payload = BuildCheckpointPayload(ckpt_seq_hash, /*height=*/77);
    Sidechain::Bitcoin::CMutableTransaction cb;
    cb.nVersion = 2;
    cb.vin.emplace_back(Sidechain::Bitcoin::COutPoint(), CScript() << 105 << OP_0);
    cb.vout.emplace_back(0, CScript() << OP_RETURN << ckpt_payload);
    btc_blk.vtx.push_back(Sidechain::Bitcoin::MakeTransactionRef(std::move(cb)));
    btc_blk.hashMerkleRoot = Hash(btc_blk.vtx[0]->GetHash());
    const uint256 btc_tip = btc_blk.GetHash();
    CDataStream ss_blk(SER_NETWORK, PROTOCOL_VERSION);
    ss_blk << btc_blk;
    const std::string raw_blk_hex = HexStr(MakeUCharSpan(ss_blk));

    std::atomic<int> phase{0};
    std::atomic<int> header_calls{0};
    std::atomic<int> block_calls{0};
    LocalMockMainchainRpc mock_rpc([&](const std::string& method, const UniValue& params) -> UniValue {
        if (method == "getbestblockhash") {
            return MakeRpcResult(UniValue(btc_tip.GetHex()));
        }
        if (method == "getchaintips") {
            UniValue tip_obj(UniValue::VOBJ);
            tip_obj.pushKV("height", 105);
            tip_obj.pushKV("hash", btc_tip.GetHex());
            tip_obj.pushKV("branchlen", 0);
            tip_obj.pushKV("status", "active");
            UniValue arr(UniValue::VARR);
            arr.push_back(tip_obj);
            return MakeRpcResult(arr);
        }
        if (method == "getblockchaininfo") {
            UniValue info(UniValue::VOBJ);
            info.pushKV("blocks", 105);
            info.pushKV("headers", 105);
            info.pushKV("initialblockdownload", false);
            return MakeRpcResult(info);
        }
        if (method == "getblockheader") {
            const std::string asked = (params.size() >= 1 && params[0].isStr()) ? params[0].get_str() : "";
            if (asked == btc_tip.GetHex()) {
                ++header_calls;
                if (phase.load() == 0) {
                    return MakeRpcError(-28, "Loading block index...");
                }
                UniValue hdr(UniValue::VOBJ);
                hdr.pushKV("hash", btc_tip.GetHex());
                hdr.pushKV("height", 105);
                hdr.pushKV("confirmations", 1);
                hdr.pushKV("previousblockhash", btc_blk.hashPrevBlock.GetHex());
                return MakeRpcResult(hdr);
            }
            return MakeRpcError(-5, "Block not found");
        }
        if (method == "getblock") {
            ++block_calls;
            if (phase.load() <= 1) {
                return MakeRpcError(-28, "Transient block read failure");
            }
            return MakeRpcResult(UniValue(raw_blk_hex));
        }
        return MakeRpcError(-32601, "unknown");
    });

    gArgs.ForceSetArg("-mainchainrpchost", "127.0.0.1");
    gArgs.ForceSetArg("-mainchainrpcport", ToString(mock_rpc.Port()));
    gArgs.ForceSetArg("-mainchainrpcuser", "testuser");
    gArgs.ForceSetArg("-mainchainrpcpassword", "testpass");
    gArgs.ForceSetArg("-poscheckpointscan", "1");

    struct RestoreAnchor {
        bool anc;
        bool val;
        bool pos;
        ~RestoreAnchor()
        {
            SetMockTime(0);
            SetMainchainValidatedTipForTesting(uint256(), -1, uint256());
            g_con_bitcoin_anchor = anc;
            g_validate_anchor = val;
            g_con_pos = pos;
            gArgs.ForceSetArg("-mainchainrpcport", "1");
            gArgs.ForceSetArg("-poscheckpointscan", ToString(DEFAULT_POS_CHECKPOINT_SCAN));
        }
    } restore_anchor{saved_anchor, saved_validate, saved_pos};

    auto has_ckpt = [&]() {
        for (const PosCheckpoint& c : GetPosCheckpoints()) {
            if (c.seq_hash == ckpt_seq_hash && c.seq_height == 77 && c.btc_height == 105 && c.btc_hash == btc_tip) {
                return true;
            }
        }
        return false;
    };

    SetMainchainValidatedTipForTesting(uint256(), -1, uint256());

    // Tick 1 (phase 0): getchaintips populates g_last_btc_tip_height_hash = btc_tip, while getblockheader fails!
    SetMockTime(1700010100);
    AnchorWatchTask(chainman);
    BOOST_REQUIRE(MainchainValidatedTip().has_value());
    BOOST_CHECK_EQUAL(MainchainValidatedTip()->first, 105);
    BOOST_CHECK(!has_ckpt());

    // Tick 2 (phase 1, quiet stationary tip after backoff): getblockheader now succeeds, getblock fails (interrupted scan)!
    phase.store(1);
    SetMockTime(1700010105);
    AnchorWatchTask(chainman);
    BOOST_CHECK_GE(block_calls.load(), 1);
    BOOST_CHECK(!has_ckpt());

    // Tick 3 (phase 2, quiet stationary tip after backoff): getblock succeeds -> checkpoint discovered!
    phase.store(2);
    SetMockTime(1700010115);
    AnchorWatchTask(chainman);
    BOOST_CHECK(has_ckpt());

    // Tick 4 (quiet stationary tip after completed scan): ZERO extra getblockheader or getblock calls!
    const int hdr_after_complete = header_calls.load();
    const int blk_after_complete = block_calls.load();
    SetMockTime(1700010130);
    AnchorWatchTask(chainman);
    BOOST_CHECK_EQUAL(header_calls.load(), hdr_after_complete);
    BOOST_CHECK_EQUAL(block_calls.load(), blk_after_complete);
}

// A parent chain daemon behind its own headers (its initial download,
// -reindex-chainstate, a block it is still fetching) answers confirmations -1
// for every block above its active tip. CheckMainchainAnchor reads where the
// daemon stands before it calls an anchor replaced: one above the tip on the
// tip's own branch gets no verdict, and none is cached, so the anchor is
// accepted as soon as the daemon has caught up; one on a branch the daemon's
// active chain left is STALE, and cached, however low the daemon stands.
BOOST_AUTO_TEST_CASE(anchor_check_against_a_daemon_behind_its_headers)
{
    struct Header {
        int height;
        uint256 prev;
        bool main; //!< on the branch the daemon's active chain is on
    };
    std::map<uint256, Header> headers;
    const auto add = [&](const std::string& name, int height, const uint256& prev, bool main) {
        uint256 hash;
        std::copy(name.begin(), name.end(), hash.begin());
        headers[hash] = Header{height, prev, main};
        return hash;
    };
    std::vector<uint256> a{add("a0", 0, uint256(), true)};
    for (int h = 1; h <= 10; ++h) a.push_back(add("a" + ToString(h), h, a.back(), true));
    std::vector<uint256> b{a[5]};
    for (int h = 6; h <= 10; ++h) b.push_back(add("b" + ToString(h), h, b.back(), false));
    const auto work = [](int height) { return ArithToUint256(arith_uint256((uint64_t)height + 1)).GetHex(); };

    std::atomic<int> active{7};
    std::atomic<int> info_calls{0};
    LocalMockMainchainRpc mock_rpc([&](const std::string& method, const UniValue& params) -> UniValue {
        const int tip = active.load();
        if (method == "getblockchaininfo") {
            ++info_calls;
            UniValue info(UniValue::VOBJ);
            info.pushKV("blocks", tip);
            info.pushKV("headers", 10);
            info.pushKV("bestblockhash", a[tip].GetHex());
            info.pushKV("chainwork", work(tip));
            info.pushKV("initialblockdownload", tip < 10);
            return MakeRpcResult(info);
        }
        if (method == "getblockheader") {
            const std::string asked = params.size() >= 1 && params[0].isStr() ? params[0].get_str() : "";
            const auto it = headers.find(uint256S(asked));
            if (it == headers.end()) return MakeRpcError(-5, "Block not found");
            const Header& h = it->second;
            UniValue hdr(UniValue::VOBJ);
            hdr.pushKV("hash", it->first.GetHex());
            hdr.pushKV("height", h.height);
            hdr.pushKV("confirmations", h.main && h.height <= tip ? tip - h.height + 1 : -1);
            if (!h.prev.IsNull()) hdr.pushKV("previousblockhash", h.prev.GetHex());
            hdr.pushKV("chainwork", work(h.height));
            return MakeRpcResult(hdr);
        }
        return MakeRpcError(-32601, "unknown");
    });
    gArgs.ForceSetArg("-mainchainrpchost", "127.0.0.1");
    gArgs.ForceSetArg("-mainchainrpcport", ToString(mock_rpc.Port()));
    gArgs.ForceSetArg("-mainchainrpcuser", "testuser");
    gArgs.ForceSetArg("-mainchainrpcpassword", "testpass");
    struct Restore {
        ~Restore()
        {
            gArgs.ForceSetArg("-mainchainrpcport", "1");
            DropAnchorCachesForTesting(-1);
        }
    } restore;
    DropAnchorCachesForTesting(-1);
    // How many off-best-chain verdicts are cached (NO_CONNECTION stores none).
    const auto stale_cached = [] { return CacheAnchorVerdictForTesting(0, uint256::ONE, AnchorCheckResult::NO_CONNECTION); };

    // Above the daemon's active tip on its own branch: no verdict, none cached.
    BOOST_CHECK(CheckMainchainAnchor(8, a[8]) == AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK(CheckMainchainAnchor(10, a[10]) == AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK_EQUAL(stale_cached(), 0U);
    // Asked again, the daemon is asked again: nothing was remembered.
    const int asked_before = info_calls.load();
    BOOST_CHECK(CheckMainchainAnchor(10, a[10]) == AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK_GT(info_calls.load(), asked_before);

    // Above the tip, on a branch that left the active chain at a5: STALE, cached.
    BOOST_CHECK(CheckMainchainAnchor(10, b[5]) == AnchorCheckResult::STALE);
    BOOST_CHECK(CheckMainchainAnchor(8, b[3]) == AnchorCheckResult::STALE);
    // At or below the tip, off the active chain: STALE, as ever.
    BOOST_CHECK(CheckMainchainAnchor(6, b[1]) == AnchorCheckResult::STALE);
    BOOST_CHECK_EQUAL(stale_cached(), 3U);

    // The daemon catches up: the anchor it could not judge is on its best chain.
    active.store(10);
    BOOST_CHECK(CheckMainchainAnchor(10, a[10]) == AnchorCheckResult::OK);
    BOOST_CHECK(CheckMainchainAnchor(8, a[8]) == AnchorCheckResult::OK);
}

namespace {
//! Point the parent chain RPC at `port` for one test, and leave it pointing
//! nowhere with the anchor caches empty afterwards.
struct MockMainchainArgs {
    explicit MockMainchainArgs(uint16_t port)
    {
        gArgs.ForceSetArg("-mainchainrpchost", "127.0.0.1");
        gArgs.ForceSetArg("-mainchainrpcport", ToString(port));
        gArgs.ForceSetArg("-mainchainrpcuser", "testuser");
        gArgs.ForceSetArg("-mainchainrpcpassword", "testpass");
        DropAnchorCachesForTesting(-1);
    }
    ~MockMainchainArgs()
    {
        gArgs.ForceSetArg("-mainchainrpcport", "1");
        DropAnchorCachesForTesting(-1);
    }
};

//! How many off-best-chain verdicts are cached (NO_CONNECTION stores none).
size_t StaleAnchorsCached()
{
    return CacheAnchorVerdictForTesting(0, uint256::ONE, AnchorCheckResult::NO_CONNECTION);
}
} // namespace

// A daemon catching up (its initial download, -reindex-chainstate) connects
// blocks between any two of its answers. The check reads where the daemon
// stands before the header it judges, so an anchor connected after the first
// answer (off the active chain then) and before the reading of the active
// chain (which then reaches the anchor's height) is judged by a header no
// older than that reading: OK, and nothing cached as replaced. An anchor the
// active chain really replaced is still STALE, from the same three answers.
BOOST_AUTO_TEST_CASE(anchor_connected_between_the_daemon_answers_is_not_stale)
{
    const uint256 below = uint256S("b099");
    const uint256 anchor = uint256S("a100");
    const uint256 rival = uint256S("c100");
    const auto work = [](int height) { return ArithToUint256(arith_uint256((uint64_t)height + 1)).GetHex(); };
    // Whether the daemon has connected `anchor` (its active tip is then
    // `anchor` at 100, before it `below` at 99), and whether `rival` is the
    // block its active chain holds at 100 instead.
    std::atomic<bool> connected{false};
    std::atomic<bool> replaced{false};
    std::mutex calls_mutex;
    std::vector<std::string> calls;
    LocalMockMainchainRpc mock_rpc([&](const std::string& method, const UniValue& params) -> UniValue {
        {
            std::lock_guard<std::mutex> lock(calls_mutex);
            calls.push_back(method);
        }
        const bool on = connected.load();
        if (method == "getblockchaininfo") {
            UniValue info(UniValue::VOBJ);
            info.pushKV("blocks", on ? 100 : 99);
            info.pushKV("headers", 100);
            info.pushKV("bestblockhash", (on ? (replaced.load() ? rival : anchor) : below).GetHex());
            info.pushKV("chainwork", work(on ? 100 : 99));
            info.pushKV("initialblockdownload", true);
            return MakeRpcResult(info);
        }
        if (method == "getblockheader") {
            const std::string asked = params.size() >= 1 && params[0].isStr() ? params[0].get_str() : "";
            if (asked != anchor.GetHex()) return MakeRpcError(-5, "Block not found");
            UniValue hdr(UniValue::VOBJ);
            hdr.pushKV("hash", anchor.GetHex());
            hdr.pushKV("height", 100);
            hdr.pushKV("confirmations", on && !replaced.load() ? 1 : -1);
            hdr.pushKV("previousblockhash", below.GetHex());
            hdr.pushKV("chainwork", work(100));
            // The daemon connects its next block as soon as it has answered.
            connected.store(true);
            return MakeRpcResult(hdr);
        }
        return MakeRpcError(-32601, "unknown");
    });
    MockMainchainArgs args(mock_rpc.Port());
    const auto take_calls = [&] {
        std::lock_guard<std::mutex> lock(calls_mutex);
        std::vector<std::string> out;
        out.swap(calls);
        return out;
    };
    const std::vector<std::string> slow_path{"getblockheader", "getblockchaininfo", "getblockheader"};

    BOOST_CHECK(CheckMainchainAnchor(100, anchor) == AnchorCheckResult::OK);
    BOOST_CHECK(take_calls() == slow_path);
    BOOST_CHECK_EQUAL(StaleAnchorsCached(), 0U);
    // Cached as canonical: asked again, the daemon is not asked.
    BOOST_CHECK(CheckMainchainAnchor(100, anchor) == AnchorCheckResult::OK);
    BOOST_CHECK(take_calls().empty());

    // The same daemon with another block at 100 on its active chain: the
    // anchor is replaced, STALE, and cached as such.
    DropAnchorCachesForTesting(-1);
    connected.store(false);
    replaced.store(true);
    BOOST_CHECK(CheckMainchainAnchor(100, anchor) == AnchorCheckResult::STALE);
    BOOST_CHECK(take_calls() == slow_path);
    BOOST_CHECK_EQUAL(StaleAnchorsCached(), 1U);
}

// A block's height never changes, so a header naming a Bitcoin block at a
// height it does not have is refused outright (HEIGHT_MISMATCH, permanent),
// whether the block is on the daemon's active chain, off it, or above its tip:
// from the one header the daemon gave, without asking where the daemon stands
// and without a verdict that depends on it.
BOOST_AUTO_TEST_CASE(anchor_off_the_active_chain_at_another_height_is_refused_outright)
{
    const uint256 orphan = uint256S("d050");  // off the active chain, at 50
    const uint256 ahead = uint256S("e120");   // above the active tip, at 120
    std::atomic<int> header_calls{0};
    std::atomic<int> info_calls{0};
    LocalMockMainchainRpc mock_rpc([&](const std::string& method, const UniValue& params) -> UniValue {
        if (method == "getblockchaininfo") {
            ++info_calls;
            UniValue info(UniValue::VOBJ);
            info.pushKV("blocks", 100);
            info.pushKV("headers", 130);
            info.pushKV("bestblockhash", uint256S("f100").GetHex());
            info.pushKV("chainwork", ArithToUint256(arith_uint256(101)).GetHex());
            info.pushKV("initialblockdownload", false);
            return MakeRpcResult(info);
        }
        if (method == "getblockheader") {
            ++header_calls;
            const std::string asked = params.size() >= 1 && params[0].isStr() ? params[0].get_str() : "";
            const bool is_orphan = asked == orphan.GetHex();
            if (!is_orphan && asked != ahead.GetHex()) return MakeRpcError(-5, "Block not found");
            UniValue hdr(UniValue::VOBJ);
            hdr.pushKV("hash", asked);
            hdr.pushKV("height", is_orphan ? 50 : 120);
            hdr.pushKV("confirmations", -1);
            hdr.pushKV("previousblockhash", uint256S("f049").GetHex());
            hdr.pushKV("chainwork", ArithToUint256(arith_uint256(is_orphan ? 51 : 121)).GetHex());
            return MakeRpcResult(hdr);
        }
        return MakeRpcError(-32601, "unknown");
    });
    MockMainchainArgs args(mock_rpc.Port());

    for (const uint32_t claimed : {51U, 49U, std::numeric_limits<uint32_t>::max()}) {
        header_calls = 0;
        info_calls = 0;
        BOOST_CHECK(CheckMainchainAnchor(claimed, orphan) == AnchorCheckResult::HEIGHT_MISMATCH);
        BOOST_CHECK_EQUAL(header_calls.load(), 1);
        BOOST_CHECK_EQUAL(info_calls.load(), 0);
    }
    header_calls = 0;
    info_calls = 0;
    BOOST_CHECK(CheckMainchainAnchor(std::numeric_limits<uint32_t>::max(), ahead) == AnchorCheckResult::HEIGHT_MISMATCH);
    BOOST_CHECK_EQUAL(header_calls.load(), 1);
    BOOST_CHECK_EQUAL(info_calls.load(), 0);
    // Permanent, so cached: asked again, the daemon is not asked.
    BOOST_CHECK(CheckMainchainAnchor(std::numeric_limits<uint32_t>::max(), ahead) == AnchorCheckResult::HEIGHT_MISMATCH);
    BOOST_CHECK_EQUAL(header_calls.load(), 1);

    // At the heights the daemon gives, the two are what their standing makes
    // them: the orphan replaced, the block above the tip no verdict yet.
    BOOST_CHECK(CheckMainchainAnchor(50, orphan) == AnchorCheckResult::STALE);
    BOOST_CHECK(CheckMainchainAnchor(120, ahead) == AnchorCheckResult::NO_CONNECTION);
}

// A block left aside on an anchor the daemon could not vouch for is asked for
// again once the daemon reaches the LOWEST anchor height left aside. A header
// names any anchor height it likes: one no daemon will ever reach must not hold
// back the request every other block left aside is waiting for.
BOOST_AUTO_TEST_CASE(an_anchor_height_no_daemon_reaches_does_not_hold_back_the_others)
{
    std::atomic<int> daemon_blocks{100};
    LocalMockMainchainRpc mock_rpc([&](const std::string& method, const UniValue&) -> UniValue {
        if (method != "getblockchaininfo") return MakeRpcError(-32601, "unknown");
        UniValue info(UniValue::VOBJ);
        info.pushKV("blocks", daemon_blocks.load());
        info.pushKV("headers", daemon_blocks.load());
        info.pushKV("bestblockhash", uint256S("f100").GetHex());
        info.pushKV("initialblockdownload", false);
        return MakeRpcResult(info);
    });
    MockMainchainArgs args(mock_rpc.Port());
    int moves = 0;
    // A daemon tip no other test uses, new at every call: the daemon moved.
    const auto moved = [&] { return uint256S(strprintf("d0d0%04x", ++moves)); };

    // Whatever an earlier test left aside: one at height 0 takes the request
    // now, and clears it.
    NoteAnchorDeferredBlock(0);
    BOOST_CHECK(RefetchDeferredBlocksForTesting(moved()));
    // Nothing left aside: nobody is asked.
    BOOST_CHECK(!RefetchDeferredBlocksForTesting(moved()));

    // Alone, a height the daemon has not reached asks nothing...
    NoteAnchorDeferredBlock(std::numeric_limits<uint32_t>::max());
    BOOST_CHECK(!RefetchDeferredBlocksForTesting(moved()));
    // ...and does not hold back a block whose anchor the daemon has reached.
    NoteAnchorDeferredBlock(100);
    const uint64_t epoch = g_anchor_refetch_epoch.load();
    const uint256 tip = moved();
    BOOST_CHECK(RefetchDeferredBlocksForTesting(tip));
    BOOST_CHECK_EQUAL(g_anchor_refetch_epoch.load(), epoch + 1);

    // Asked at most once per daemon state: left aside again on the same tip,
    // nobody is asked until the daemon moves.
    NoteAnchorDeferredBlock(100);
    BOOST_CHECK(!RefetchDeferredBlocksForTesting(tip));
    BOOST_CHECK(RefetchDeferredBlocksForTesting(moved()));

    // A block anchored above the daemon waits for the daemon to reach it.
    NoteAnchorDeferredBlock(101);
    BOOST_CHECK(!RefetchDeferredBlocksForTesting(moved()));
    daemon_blocks = 101;
    BOOST_CHECK(RefetchDeferredBlocksForTesting(moved()));
    BOOST_CHECK(!RefetchDeferredBlocksForTesting(moved()));
}
#endif // WIN32

BOOST_AUTO_TEST_CASE(btcpay_early_classified_tip_move_with_held_claim_invalidates_snapshot)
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
            BtcPaymentReattachTick(*cm);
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

    auto make_claim_for_btc_header = [&](uint32_t target_btc_height,
                                         const Sidechain::Bitcoin::CBlockHeader& btc_hdr,
                                         const std::vector<unsigned char>& pay_stripped,
                                         const uint256& cb_sha256,
                                         const std::vector<uint256>& leaves) -> CTransactionRef {
        const std::vector<unsigned char> rec = BtcPayment::BuildPaymentRecord(
            target_btc_height,
            /*coin_anchor_height=*/100,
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

    auto make_btc_branch = [&](uint32_t nonce,
                               Sidechain::Bitcoin::CBlockHeader& hdr_out,
                               std::vector<unsigned char>& pay_out,
                               uint256& cb_sha_out,
                               std::vector<uint256>& leaves_out) -> uint256 {
        Sidechain::Bitcoin::CMutableTransaction btc_mtx;
        btc_mtx.nVersion = 2;
        btc_mtx.vin.emplace_back(Sidechain::Bitcoin::COutPoint(InsecureRand256(), 0));
        btc_mtx.vout.emplace_back(10000, CScript() << OP_TRUE);
        CDataStream ss_pay(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
        ss_pay << btc_mtx;
        pay_out.assign(UCharCast(ss_pay.data()), UCharCast(ss_pay.data() + ss_pay.size()));
        const std::vector<unsigned char> fake_cb{'c', 'b', '2', 'd'};
        CSHA256().Write(fake_cb.data(), fake_cb.size()).Finalize(cb_sha_out.begin());
        const uint256 leaf0 = Hash(fake_cb);
        const uint256 leaf1 = Hash(pay_out);
        leaves_out = {leaf0, leaf1};
        hdr_out = Sidechain::Bitcoin::CBlockHeader{};
        hdr_out.nVersion = 0x20000000;
        hdr_out.hashPrevBlock = InsecureRand256();
        hdr_out.hashMerkleRoot = Hash(leaf0, leaf1);
        hdr_out.nTime = 1700020000 + nonce;
        hdr_out.nBits = 0x207fffff;
        hdr_out.nNonce = nonce;
        return hdr_out.GetHash();
    };

    // Enable early set and activate at height 1 (next_height = 2 >= 2, anchor = 100).
    BtcPaymentReattachTick(chainman);
    {
        LOCK(cs_main);
        cs.m_chain.SetTip(active_h1);
        cs.CoinsTip().SetBestBlock(active_h1->GetBlockHash());
    }

    Sidechain::Bitcoin::CBlockHeader old_hdr, new_hdr;
    std::vector<unsigned char> old_pay, new_pay;
    uint256 old_cb_sha, new_cb_sha;
    std::vector<uint256> old_leaves, new_leaves;
    const uint256 old_hash_101 = make_btc_branch(1, old_hdr, old_pay, old_cb_sha, old_leaves);
    const uint256 new_hash_101 = make_btc_branch(2, new_hdr, new_pay, new_cb_sha, new_leaves);
    BOOST_REQUIRE(old_hash_101 != new_hash_101);

    // Seed snapshot on old branch (101, old_hash_101) and admit a pre-existing held claim so g_btcpay_early is non-empty.
    SetMainchainValidatedTipForTesting(old_hash_101, 101, old_hash_101);
    BtcPayEarlyNoteMainchainTip(chainman, /*count=*/101, old_hash_101, uint256(), /*extension=*/false);
    BOOST_REQUIRE(BtcPayEarlySnapshotHashAtForTesting(101) == old_hash_101);

    const CTransactionRef held_old_claim = make_claim_for_btc_header(101, old_hdr, old_pay, old_cb_sha, old_leaves);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, held_old_claim, /*max_fee_value=*/0, /*source=*/11) == BtcPayEarlyOutcome::HELD);
    }
    BOOST_REQUIRE_EQUAL(BtcPayEarlyUsage().count, 1U);

    // Classified non-extension tip move (reorg at height 101 -> new_hash_101) while a claim is already held:
    // the stale snapshot for old_hash_101 MUST be cleared immediately.
    SetMainchainValidatedTipForTesting(uint256(), -1, uint256());
    g_btcpay_attach_wake = false;
    BtcPayEarlyNoteMainchainTip(chainman, /*count=*/101, new_hash_101, old_hash_101, /*extension=*/false);
    BOOST_CHECK(g_btcpay_attach_wake.load());
    BOOST_CHECK_EQUAL(BtcPayEarlyUsage().bitcoin_view, -1);
    BOOST_CHECK(!BtcPayEarlySnapshotHashAtForTesting(101).has_value());

    // Offering a second old-branch claim with no validated watcher tip MUST NOT be admitted as HELD / verified.
    const CTransactionRef second_old_claim = make_claim_for_btc_header(101, old_hdr, old_pay, old_cb_sha, old_leaves);
    {
        LOCK(cs_main);
        const BtcPayEarlyOutcome out_old = BtcPayEarlyOffer(cs, second_old_claim, /*max_fee_value=*/0, /*source=*/12);
        BOOST_CHECK(out_old != BtcPayEarlyOutcome::HELD);
        BOOST_CHECK(out_old == BtcPayEarlyOutcome::HELD_UNVERIFIED);
    }

    // Once the watcher's validated tip reflects new_hash_101, an old-branch claim is rejected outright (NOT_EARLY),
    // while a new-branch claim seeds the new branch and is admitted as HELD.
    SetMainchainValidatedTipForTesting(new_hash_101, 101, new_hash_101);
    const CTransactionRef third_old_claim = make_claim_for_btc_header(101, old_hdr, old_pay, old_cb_sha, old_leaves);
    const CTransactionRef new_branch_claim = make_claim_for_btc_header(101, new_hdr, new_pay, new_cb_sha, new_leaves);
    {
        LOCK(cs_main);
        BOOST_CHECK(BtcPayEarlyOffer(cs, third_old_claim, /*max_fee_value=*/0, /*source=*/13) == BtcPayEarlyOutcome::NOT_EARLY);
        BOOST_CHECK(BtcPayEarlyOffer(cs, new_branch_claim, /*max_fee_value=*/0, /*source=*/14) == BtcPayEarlyOutcome::HELD);
    }
    BOOST_CHECK(BtcPayEarlySnapshotHashAtForTesting(101) == new_hash_101);

    // Classified extension of the exact snapshot tip (101, new_hash_101 -> 102, ext_hash_102) with held claims:
    // retains the canonical entry at 101 rather than wiping the snapshot.
    const uint256 ext_hash_102 = InsecureRand256();
    BtcPayEarlyNoteMainchainTip(chainman, /*count=*/102, ext_hash_102, new_hash_101, /*extension=*/true);
    BOOST_CHECK(BtcPayEarlySnapshotHashAtForTesting(101) == new_hash_101);
}

// The waiting graph includes ordinary followers as well as proof claims.
BOOST_AUTO_TEST_CASE(btcpay_waiting_chain_liveness_and_order)
{
    const COutPoint funding(InsecureRand256(), 0);
    std::map<uint256, CTransactionRef> held;
    std::vector<uint256> chain;
    COutPoint prev = funding;
    for (size_t i = 0; i < 32; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(prev);
        tx.vout.resize(1);
        tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
        auto ref = MakeTransactionRef(tx);
        chain.push_back(ref->GetHash());
        held.emplace(ref->GetHash(), ref);
        prev = COutPoint(ref->GetHash(), 0);
    }
    const std::vector<uint256> reverse(chain.rbegin(), chain.rend());
    for (size_t length : {2U, 3U, 32U}) {
        auto prefix = held;
        for (size_t i = length; i < chain.size(); ++i) prefix.erase(chain[i]);
        const auto order = BtcPayment::LiveWaitingOrder(prefix, {funding}, reverse);
        BOOST_REQUIRE_EQUAL(order.size(), length);
        BOOST_CHECK(std::equal(order.begin(), order.end(), chain.begin()));
        // A confirmed conflict on the root coin kills the entire chain.
        BOOST_CHECK(BtcPayment::LiveWaitingOrder(prefix, {}, reverse).empty());
    }
    // Expiry or cap eviction of a middle parent prunes every later claim.
    held.erase(chain[1]);
    auto order = BtcPayment::LiveWaitingOrder(held, {funding}, reverse);
    BOOST_REQUIRE_EQUAL(order.size(), 1U);
    BOOST_CHECK(order.front() == chain.front());
    // The same parent in the mempool or chain supplies an actual output.
    order = BtcPayment::LiveWaitingOrder(held, {funding, COutPoint(chain[1], 0)}, reverse);
    BOOST_CHECK_EQUAL(order.size(), 31U);
}

BOOST_AUTO_TEST_CASE(btcpay_waiting_all_inputs_bounds_and_cycles)
{
    const COutPoint funding(InsecureRand256(), 0), fee(InsecureRand256(), 1);
    CMutableTransaction parent;
    parent.vin.emplace_back(funding);
    parent.vout.resize(1);
    parent.vout[0].scriptPubKey = CScript() << OP_TRUE;
    const auto a = MakeTransactionRef(parent);
    CMutableTransaction child;
    child.vin.emplace_back(COutPoint(a->GetHash(), 0));
    child.vin.emplace_back(fee);
    child.vout = parent.vout;
    auto b = MakeTransactionRef(child);
    auto check = [&](const CTransactionRef& tx, const std::set<COutPoint>& available, size_t count) {
        const std::map<uint256, CTransactionRef> held{{a->GetHash(), a}, {tx->GetHash(), tx}};
        BOOST_CHECK_EQUAL(BtcPayment::LiveWaitingOrder(held, available, {tx->GetHash(), a->GetHash()}).size(), count);
    };
    check(b, {funding, fee}, 2);
    check(b, {funding}, 1); // a fee input or second lock must also survive
    child.vin[0].prevout.n = 1;
    check(MakeTransactionRef(child), {funding, fee}, 1);
    child.vin[0].prevout.n = 0;
    child.vin[1].m_is_pegin = true;
    check(MakeTransactionRef(child), {funding}, 2);

    // Artificial map keys exercise cycle handling without constructing a
    // transaction hash cycle (which cannot occur in a valid transaction graph).
    const uint256 x = InsecureRand256(), y = InsecureRand256();
    parent.vin[0].prevout = COutPoint(y, 0);
    child.vin.resize(1);
    child.vin[0].prevout = COutPoint(x, 0);
    const std::map<uint256, CTransactionRef> cycle{{x, MakeTransactionRef(parent)}, {y, MakeTransactionRef(child)}};
    BOOST_CHECK(BtcPayment::LiveWaitingOrder(cycle, {}, {x, y}).empty());
}

BOOST_AUTO_TEST_CASE(btcpay_waiting_multiple_parents_and_unspendable_output)
{
    const COutPoint left_coin(InsecureRand256(), 0), right_coin(InsecureRand256(), 0);
    CMutableTransaction left;
    left.vin.emplace_back(left_coin);
    left.vout.resize(2);
    left.vout[0].scriptPubKey = CScript() << OP_TRUE;
    left.vout[1].scriptPubKey = CScript() << OP_RETURN;
    CMutableTransaction right(left);
    right.vin[0].prevout = right_coin;
    const auto a = MakeTransactionRef(left), b = MakeTransactionRef(right);
    CMutableTransaction join;
    join.vin.emplace_back(COutPoint(a->GetHash(), 0));
    join.vin.emplace_back(COutPoint(b->GetHash(), 0));
    join.vout = left.vout;
    auto c = MakeTransactionRef(join);
    std::map<uint256, CTransactionRef> held{{a->GetHash(), a}, {b->GetHash(), b}, {c->GetHash(), c}};
    const std::vector<uint256> priority{c->GetHash(), b->GetHash(), a->GetHash()};
    const auto order = BtcPayment::LiveWaitingOrder(held, {left_coin, right_coin}, priority);
    BOOST_REQUIRE_EQUAL(order.size(), 3U);
    BOOST_CHECK(order[0] == b->GetHash()); // fee priority among independent roots
    BOOST_CHECK(order[1] == a->GetHash());
    BOOST_CHECK(order[2] == c->GetHash());
    BOOST_CHECK_EQUAL(BtcPayment::LiveWaitingOrder(held, {left_coin}, priority).size(), 1U);
    held.erase(c->GetHash());
    join.vin[0].prevout.n = 1;
    c = MakeTransactionRef(join);
    held.emplace(c->GetHash(), c);
    BOOST_CHECK_EQUAL(BtcPayment::LiveWaitingOrder(held, {left_coin, right_coin}, {}).size(), 2U);
}

BOOST_AUTO_TEST_SUITE_END()
