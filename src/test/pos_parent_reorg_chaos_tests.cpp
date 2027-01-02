// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Deterministic unit tests for parent-chain difficulty-1 block bursts,
// equal-height competing parent branches, and 6..20-block parent-chain reorgs
// across PoS escaping-stall MTP gates, anchor caches, and checkpoint finality.

#include <anchor.h>
#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <mainchainrpc.h>
#include <pos.h>
#include <primitives/bitcoin/block.h>
#include <primitives/bitcoin/transaction.h>
#include <rpc/protocol.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/system.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#ifndef WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <univalue.h>
#include <vector>

namespace {

uint256 MakeTagHash(uint32_t branch, uint32_t height)
{
    arith_uint256 v = (arith_uint256(branch) << 64) + arith_uint256(height) + arith_uint256(0x5730000ULL);
    return ArithToUint256(v);
}

#ifndef WIN32
class MockParentRpcServer
{
public:
    using Handler = std::function<UniValue(const std::string& method, const UniValue& params)>;

    explicit MockParentRpcServer(Handler handler) : m_handler(std::move(handler))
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

    ~MockParentRpcServer()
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
        uint64_t length = 0;
        if (!ParseUInt64(lower.substr(i, end - i), &length)) return 0;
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
        if (!reply.isObject() || (!reply.exists("result") && !reply.exists("error"))) {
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

UniValue RpcOk(const UniValue& result)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("result", result);
    o.pushKV("error", NullUniValue);
    return o;
}

UniValue RpcErr(int code, const std::string& msg)
{
    UniValue err(UniValue::VOBJ);
    err.pushKV("code", code);
    err.pushKV("message", msg);
    UniValue o(UniValue::VOBJ);
    o.pushKV("result", NullUniValue);
    o.pushKV("error", err);
    return o;
}
#endif // !WIN32

struct ParentChaosCheckpointFixture : TestChain100Setup {
    ParentChaosCheckpointFixture() : TestChain100Setup({"-poscheckpointdepth=6"})
    {
        ClearPosCheckpointsForTesting();
        DropAnchorCachesForTesting(-1);
    }
    ~ParentChaosCheckpointFixture()
    {
        ClearPosCheckpointsForTesting();
        DropAnchorCachesForTesting(-1);
        const std::string datadir = gArgs.GetArg("-datadir", "");
        const char* argv[] = {"dummy"};
        std::string err;
        gArgs.ParseParameters(1, argv, err);
        if (!datadir.empty()) gArgs.ForceSetArg("-datadir", datadir);
    }

    uint256 CommitSeqCheckpointOnParentBranch(int branch_id, int btc_height, const uint256& seq_hash, uint32_t seq_height,
                                              AnchorCheckResult initial_verdict)
    {
        Sidechain::Bitcoin::CMutableTransaction mtx;
        mtx.vout.emplace_back(0, CScript() << OP_RETURN << BuildCheckpointPayload(seq_hash, seq_height));
        Sidechain::Bitcoin::CBlock btc_block;
        btc_block.vtx.push_back(Sidechain::Bitcoin::MakeTransactionRef(Sidechain::Bitcoin::CTransaction(mtx)));
        const uint256 btc_hash = MakeTagHash((uint32_t)branch_id, (uint32_t)btc_height);
        CacheAnchorVerdictForTesting((uint32_t)btc_height, btc_hash, initial_verdict);
        ScanRawBlockForCheckpoints(btc_block, btc_height, btc_hash);
        return btc_hash;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_parent_reorg_chaos_tests, BasicTestingSetup)

#ifndef WIN32
//! Scenario (a): rapid multi-block minimum-difficulty bursts advance parent
//! height well past POS_ESCAPING_STALL_ANCHOR_GAP (+3..+18) without advancing
//! median-time-past by g_pos_escape_stall_mtp_gap (600 s). PosEscapingStallAllowed
//! passes from +3 onward, while CheckEscapingStallMtpGap enforces the exact
//! 599 s / 600 s boundary, handles backward MTP warps, and treats missing
//! headers mid-reorg as retriable UNKNOWN rather than permanent TOO_SOON.
BOOST_AUTO_TEST_CASE(difficulty_burst_height_advance_vs_mtp_gap_boundaries)
{
    struct RestoreGlobals {
        bool validate = g_validate_anchor;
        int64_t gap = g_pos_escape_stall_mtp_gap;
        int height = g_pos_escape_stall_mtp_height;
        ~RestoreGlobals()
        {
            g_validate_anchor = validate;
            g_pos_escape_stall_mtp_gap = gap;
            g_pos_escape_stall_mtp_height = height;
            const std::string datadir = gArgs.GetArg("-datadir", "");
            const char* argv[] = {"dummy"};
            std::string err;
            gArgs.ParseParameters(1, argv, err);
            if (!datadir.empty()) gArgs.ForceSetArg("-datadir", datadir);
        }
    } restore;

    g_validate_anchor = true;
    g_pos_escape_stall_mtp_gap = 600;
    g_pos_escape_stall_mtp_height = 1;

    constexpr int64_t kBaseMtp = 1760000000;
    const uint256 base_anchor = MakeTagHash(1, 100);
    std::mutex mtp_mutex;
    std::map<uint256, int64_t> mtp_by_hash;
    mtp_by_hash[base_anchor] = kBaseMtp;

    // 15-block difficulty-1 burst: heights 101..115 arrive in seconds.
    // Blocks 101..105 keep MTP flat (+0 s); blocks 106..112 drift up to +599 s;
    // block 113 hits the exact +600 s boundary; block 114 simulates a -120 s
    // timestamp-warp fork whose MTP sits below the parent's anchor MTP.
    for (uint32_t h = 101; h <= 105; ++h) {
        mtp_by_hash[MakeTagHash(1, h)] = kBaseMtp;
    }
    for (uint32_t h = 106; h <= 111; ++h) {
        mtp_by_hash[MakeTagHash(1, h)] = kBaseMtp + (int64_t)(h - 105) * 90;
    }
    const uint256 anchor_599 = MakeTagHash(1, 112);
    const uint256 anchor_600 = MakeTagHash(1, 113);
    const uint256 anchor_warp_back = MakeTagHash(2, 114);
    const uint256 anchor_unknown = MakeTagHash(3, 115);
    mtp_by_hash[anchor_599] = kBaseMtp + 599;
    mtp_by_hash[anchor_600] = kBaseMtp + 600;
    mtp_by_hash[anchor_warp_back] = kBaseMtp - 120;

    MockParentRpcServer mock_rpc([&](const std::string& method, const UniValue& params) -> UniValue {
        if (method == "getblockheader" && params.isArray() && !params.empty() && params[0].isStr()) {
            const uint256 h = uint256S(params[0].get_str());
            int64_t mtp = 0;
            {
                std::lock_guard<std::mutex> lock(mtp_mutex);
                auto it = mtp_by_hash.find(h);
                if (it == mtp_by_hash.end()) {
                    return RpcErr(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
                }
                mtp = it->second;
            }
            UniValue hdr(UniValue::VOBJ);
            hdr.pushKV("hash", h.GetHex());
            hdr.pushKV("mediantime", mtp);
            hdr.pushKV("confirmations", 1);
            return RpcOk(hdr);
        }
        return RpcErr(RPC_METHOD_NOT_FOUND, "Unsupported method");
    });

    gArgs.ForceSetArg("-mainchainrpchost", "127.0.0.1");
    gArgs.ForceSetArg("-mainchainrpcport", ToString(mock_rpc.Port()));
    gArgs.ForceSetArg("-mainchainrpcuser", "testuser");
    gArgs.ForceSetArg("-mainchainrpcpassword", "testpass");
    gArgs.ForceSetArg("-mainchainrpctimeout", "2");

    // Heights +1 and +2 fail PosEscapingStallAllowed outright.
    BOOST_CHECK(!PosEscapingStallAllowed(100, 101));
    BOOST_CHECK(!PosEscapingStallAllowed(100, 102));

    // Heights 103..112 (+3..+12) all satisfy PosEscapingStallAllowed, yet every
    // one fails CheckEscapingStallMtpGap with TOO_SOON because MTP moved < 600 s.
    for (uint32_t h = 103; h <= 111; ++h) {
        BOOST_CHECK(PosEscapingStallAllowed(100, h));
        BOOST_CHECK(CheckEscapingStallMtpGap(base_anchor, MakeTagHash(1, h), 50) ==
                    EscapeStallTimeVerdict::TOO_SOON);
    }
    BOOST_CHECK(PosEscapingStallAllowed(100, 112));
    BOOST_CHECK(CheckEscapingStallMtpGap(base_anchor, anchor_599, 50) ==
                EscapeStallTimeVerdict::TOO_SOON);

    // Exact +600 s boundary passes both height and MTP gates.
    BOOST_CHECK(PosEscapingStallAllowed(100, 113));
    BOOST_CHECK(CheckEscapingStallMtpGap(base_anchor, anchor_600, 50) ==
                EscapeStallTimeVerdict::ALLOWED);

    // Backward MTP delta (timestamp-warp rival branch) is rejected cleanly
    // without integer wraparound.
    BOOST_CHECK(PosEscapingStallAllowed(100, 114));
    BOOST_CHECK(CheckEscapingStallMtpGap(base_anchor, anchor_warp_back, 50) ==
                EscapeStallTimeVerdict::TOO_SOON);

    // Unknown parent block mid-reorg returns soft UNKNOWN (not cached), and
    // resolves to ALLOWED once the parent daemon learns the header.
    BOOST_CHECK(PosEscapingStallAllowed(100, 115));
    BOOST_CHECK(CheckEscapingStallMtpGap(base_anchor, anchor_unknown, 50) ==
                EscapeStallTimeVerdict::UNKNOWN);
    {
        std::lock_guard<std::mutex> lock(mtp_mutex);
        mtp_by_hash[anchor_unknown] = kBaseMtp + 720;
    }
    BOOST_CHECK(CheckEscapingStallMtpGap(base_anchor, anchor_unknown, 50) ==
                EscapeStallTimeVerdict::ALLOWED);
}
#endif // !WIN32

//! Scenario (b): equal-height competing parent-chain branches (6..20 blocks
//! deep) back new anchors off to the lowest common fork point when uncommitted,
//! honor committed anchors on the active branch, and trigger exact fork-point
//! cache invalidation and moved_below detection when the active tip switches.
BOOST_AUTO_TEST_CASE(equal_height_competing_parent_branches_and_tip_switch)
{
    using Br = std::vector<std::pair<int, int>>;

    // Three equal-height competing branches at height 5000 with depths 6, 12,
    // and 20: uncommitted selection backs all the way down to 5000 - 20 = 4980.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(5000, 2, Br{{5000, 6}, {5000, 12}, {5000, 20}}), 4980);

    // Once Sequentia is committed at 4985 (above the 20-deep fork at 4980, below
    // the 12-deep fork at 4988 and 6-deep fork at 4994), the 20-deep rival drops
    // out while the 12-deep rival at 4988 still bounds new anchors to 4988.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(5000, 2, Br{{5000, 6}, {5000, 12}, {5000, 20}}, 4985), 4988);

    // Once committed at 4995 (above all three fork points), the active tip 5000
    // is uncontested even though all three rivals remain at equal height 5000.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(5000, 2, Br{{5000, 6}, {5000, 12}, {5000, 20}}, 4995), 5000);

    // Verify getchaintips parsing and ClassifyChangedBranches across a tip
    // switch between two equal-work / overtaking 14-block branches (fork at 4986).
    const uint256 tip_a = MakeTagHash(10, 5000);
    const uint256 tip_b_equal = MakeTagHash(20, 5000);
    const uint256 tip_b_ahead = MakeTagHash(20, 5001);

    UniValue before_json(UniValue::VARR);
    {
        UniValue a(UniValue::VOBJ);
        a.pushKV("height", 5000);
        a.pushKV("hash", tip_a.GetHex());
        a.pushKV("branchlen", 0);
        a.pushKV("status", "active");
        before_json.push_back(a);

        UniValue b(UniValue::VOBJ);
        b.pushKV("height", 5000);
        b.pushKV("hash", tip_b_equal.GetHex());
        b.pushKV("branchlen", 14);
        b.pushKV("status", "valid-headers");
        before_json.push_back(b);
    }

    UniValue after_json(UniValue::VARR);
    {
        UniValue b(UniValue::VOBJ);
        b.pushKV("height", 5001);
        b.pushKV("hash", tip_b_ahead.GetHex());
        b.pushKV("branchlen", 0);
        b.pushKV("status", "active");
        after_json.push_back(b);

        UniValue a(UniValue::VOBJ);
        a.pushKV("height", 5000);
        a.pushKV("hash", tip_a.GetHex());
        a.pushKV("branchlen", 14);
        a.pushKV("status", "valid-fork");
        after_json.push_back(a);
    }

    MainchainChainTips tips_before, tips_after;
    BOOST_REQUIRE(ParseMainchainChainTips(before_json, tips_before));
    BOOST_REQUIRE(ParseMainchainChainTips(after_json, tips_after));

    const arith_uint256 old_work(1000);
    const ChangedBranches changed = ClassifyChangedBranches(
        tips_before, tips_after, old_work,
        [&](const uint256&) -> std::optional<arith_uint256> { return arith_uint256(1000); });
    BOOST_REQUIRE(changed.recheck_above.has_value());
    BOOST_REQUIRE(changed.moved_below.has_value());
    BOOST_CHECK_EQUAL(*changed.recheck_above, 4986);
    BOOST_CHECK_EQUAL(*changed.moved_below, 4986);

    // BoundedAnchorSet::EraseFrom drops cached verdicts strictly above the
    // unchanged fork height 4986 while preserving anchors at and below 4986.
    BoundedAnchorSet cache(64);
    for (uint32_t h = 4984; h <= 5000; ++h) {
        cache.insert({h, MakeTagHash(10, h)});
    }
    cache.EraseFrom({4987, uint256{}});
    BOOST_CHECK(cache.count({4984, MakeTagHash(10, 4984)}));
    BOOST_CHECK(cache.count({4986, MakeTagHash(10, 4986)}));
    BOOST_CHECK(!cache.count({4987, MakeTagHash(10, 4987)}));
    BOOST_CHECK(!cache.count({5000, MakeTagHash(10, 5000)}));
}

//! Scenario (c): deep 6-block and 20-block parent-chain reorgs mid-checkpoint
//! scanning. When a parent reorg orphans the parent blocks holding buried
//! SEQCKPT commitments, UpdatePosFinality retreats the checkpoint finality
//! floor rather than pinning the node to orphaned parent commitments, and
//! advances cleanly once replacement commitments bury on the new parent chain.
BOOST_FIXTURE_TEST_CASE(deep_6_to_20_block_parent_reorg_checkpoint_retreat_and_recovery, ParentChaosCheckpointFixture)
{
    ChainstateManager& chainman = *m_node.chainman;
    uint256 seq_h20, seq_h45, seq_h70, seq_h85;
    {
        LOCK(cs_main);
        seq_h20 = chainman.ActiveChain()[20]->GetBlockHash();
        seq_h45 = chainman.ActiveChain()[45]->GetBlockHash();
        seq_h70 = chainman.ActiveChain()[70]->GetBlockHash();
        seq_h85 = chainman.ActiveChain()[85]->GetBlockHash();
    }

    // Common trunk checkpoint at parent height 990 (buried well below all forks).
    (void)CommitSeqCheckpointOnParentBranch(/*branch_id=*/1, /*btc_height=*/990, seq_h20, 20, AnchorCheckResult::OK);

    // --- 6-block parent reorg (fork at parent height 1000, tip 1006) ---
    const uint256 ckpt_branch1_h1001 =
        CommitSeqCheckpointOnParentBranch(/*branch_id=*/1, /*btc_height=*/1001, seq_h45, 45, AnchorCheckResult::OK);
    UpdatePosFinalityForTesting(chainman, /*btc_tip_height=*/1006);
    {
        int fin_h = -1;
        uint256 fin_hash;
        BOOST_REQUIRE(GetPosFinalizedCheckpoint(fin_h, fin_hash));
        BOOST_CHECK_EQUAL(fin_h, 45);
        BOOST_CHECK_EQUAL(fin_hash, seq_h45);
    }

    // Parent reorgs 6 blocks deep back to 1000 onto branch 2 (tip 1007),
    // orphaning parent block 1001 on branch 1 without re-including seq_h45's tx.
    DropAnchorCachesForTesting(1000);
    CacheAnchorVerdictForTesting(1001, ckpt_branch1_h1001, AnchorCheckResult::STALE);
    UpdatePosFinalityForTesting(chainman, /*btc_tip_height=*/1007);
    {
        int fin_h = -1;
        uint256 fin_hash;
        // Floor retreats cleanly from 45 back to the still-canonical trunk checkpoint at 20.
        BOOST_REQUIRE(GetPosFinalizedCheckpoint(fin_h, fin_hash));
        BOOST_CHECK_EQUAL(fin_h, 20);
        BOOST_CHECK_EQUAL(fin_hash, seq_h20);
    }

    // --- 20-block deep parent reorg (fork at parent height 1010, tip 1030) ---
    // Branch 2 buries two checkpoints inside the 20-block span (at 1012 and 1024).
    const uint256 ckpt_branch2_h1012 =
        CommitSeqCheckpointOnParentBranch(/*branch_id=*/2, /*btc_height=*/1012, seq_h45, 45, AnchorCheckResult::OK);
    const uint256 ckpt_branch2_h1024 =
        CommitSeqCheckpointOnParentBranch(/*branch_id=*/2, /*btc_height=*/1024, seq_h70, 70, AnchorCheckResult::OK);
    UpdatePosFinalityForTesting(chainman, /*btc_tip_height=*/1030);
    {
        int fin_h = -1;
        uint256 fin_hash;
        BOOST_REQUIRE(GetPosFinalizedCheckpoint(fin_h, fin_hash));
        BOOST_CHECK_EQUAL(fin_h, 70);
        BOOST_CHECK_EQUAL(fin_hash, seq_h70);
    }

    // A 20-block parent reorg replaces heights 1011..1030 with branch 3 (tip 1031).
    // Both commitments on branch 2 become STALE; the floor retreats back to 20.
    DropAnchorCachesForTesting(1010);
    CacheAnchorVerdictForTesting(1012, ckpt_branch2_h1012, AnchorCheckResult::STALE);
    CacheAnchorVerdictForTesting(1024, ckpt_branch2_h1024, AnchorCheckResult::STALE);
    UpdatePosFinalityForTesting(chainman, /*btc_tip_height=*/1031);
    {
        int fin_h = -1;
        uint256 fin_hash;
        BOOST_REQUIRE(GetPosFinalizedCheckpoint(fin_h, fin_hash));
        BOOST_CHECK_EQUAL(fin_h, 20);
        BOOST_CHECK_EQUAL(fin_hash, seq_h20);
    }

    // Branch 3 commits seq_h85 at parent height 1026; at tip 1030 (depth 5 < 6)
    // it is not yet buried, and at tip 1031 (depth 6) it finalizes height 85.
    (void)CommitSeqCheckpointOnParentBranch(/*branch_id=*/3, /*btc_height=*/1026, seq_h85, 85, AnchorCheckResult::OK);
    UpdatePosFinalityForTesting(chainman, /*btc_tip_height=*/1030);
    {
        int fin_h = -1;
        uint256 fin_hash;
        BOOST_REQUIRE(GetPosFinalizedCheckpoint(fin_h, fin_hash));
        BOOST_CHECK_EQUAL(fin_h, 20);
    }
    UpdatePosFinalityForTesting(chainman, /*btc_tip_height=*/1031);
    {
        int fin_h = -1;
        uint256 fin_hash;
        BOOST_REQUIRE(GetPosFinalizedCheckpoint(fin_h, fin_hash));
        BOOST_CHECK_EQUAL(fin_h, 85);
        BOOST_CHECK_EQUAL(fin_hash, seq_h85);
    }

    // Trimming checkpoints while branch 3 is canonical drops stale commitments
    // before touching the active floor holder at height 85.
    TrimPosCheckpoints(chainman, /*max_entries=*/2, /*btc_tip_height=*/1031);
    UpdatePosFinalityForTesting(chainman, /*btc_tip_height=*/1031);
    {
        int fin_h = -1;
        uint256 fin_hash;
        BOOST_REQUIRE(GetPosFinalizedCheckpoint(fin_h, fin_hash));
        BOOST_CHECK_EQUAL(fin_h, 85);
        BOOST_CHECK_EQUAL(fin_hash, seq_h85);
    }
}

BOOST_AUTO_TEST_SUITE_END()
