// Distributed under the MIT software license, see COPYING.
#include <pos_finality_consensus.h>

#include <anchor.h>
#include <chain.h>
#include <consensus/validation.h>
#include <pos_round_nominate.h>
#include <undo.h>
#include <vrf.h>

#include <cstring>

bool PosHeaderFailures::Allow(const std::string& address, const std::string& subnet, int64_t now)
{
    auto expired = [&](Window& w) {
        while (!w.empty() && w.front() <= now - 10000) w.pop_front();
        return w.empty();
    };
    if (windows.size() >= 4095) {
        for (auto it = windows.begin(); it != windows.end();) {
            if (expired(it->second)) it = windows.erase(it);
            else ++it;
        }
    }
    for (const auto& key : {"ip/" + address, "net/" + subnet}) {
        auto it = windows.find(key);
        if (it != windows.end() && !expired(it->second) && it->second.size() >= 10) return false;
    }
    return true;
}

void PosHeaderFailures::Failed(const std::string& address, const std::string& subnet, int64_t now)
{
    if (!Allow(address, subnet, now)) return;
    const auto ip = "ip/" + address, net = "net/" + subnet;
    for (const auto& key : {ip,net}) {
        if (windows.size() >= 4096 && !windows.count(key)) {
            auto victim = windows.end();
            for (auto it = windows.begin(); it != windows.end(); ++it) {
                if (it->first == ip || it->first == net || it->second.size() >= 10) continue;
                if (victim == windows.end() ||
                    std::make_pair(it->second.size(),it->second.back()) <
                    std::make_pair(victim->second.size(),victim->second.back())) victim = it;
            }
            if (victim == windows.end()) continue;
            windows.erase(victim);
        }
        windows[key].push_back(now);
    }
}

bool PosHeaderParentReady(const CBlockIndex& parent)
{
    if (parent.nHeight == 0) return parent.IsValid(BLOCK_VALID_TRANSACTIONS);
    return parent.IsValid(BLOCK_VALID_SCRIPTS) ||
        ((parent.nStatus & BLOCK_HAVE_DATA) && (parent.nStatus & BLOCK_POS_ARCHIVES) &&
         parent.IsValid(BLOCK_VALID_TRANSACTIONS));
}

PosRoundCommitteeRecord PosNextCommittee(const CBlockIndex& tip)
{
    const auto& reg = StakeRegistry::GetInstance();
    PosRoundCommitteeRecord c;
    c.height = tip.nHeight+1;
    c.parent = tip.GetBlockHash();
    c.quorum = PosSlotQuorumAt(reg, c.height);
    auto seats = PosPublicCommitteeSeats(reg, ComputePosSeed(PosScopeParent(&tip)->m_anchor_hash, c.height), c.height);
    c.seats = seats.seats;
    c.identities = seats.members;
    for (const auto& id : c.identities) c.bls.push_back(reg.GetBls(id));
    for (const auto& [id, w] : reg.Weights()) if (w) c.leader_weights.emplace(id, w);
    c.has_leader_weights = true;
    c.has_election_config_fingerprint = true;
    c.election_config_fingerprint = PosElectionConfigFingerprint();
    return c;
}

void PosShortenLocator(std::vector<uint256>& locator)
{
    if (locator.size() > 16) locator.erase(locator.begin()+4, locator.end()-12);
}

bool PosCheckFinalHeader(const CBlockHeader& header, const CBlockIndex& parent,
                         const std::optional<PosRoundCommitteeRecord>& committee, const uint256& genesis,
                         BlockValidationState& state)
{
    if (!PosHeaderParentReady(parent) || !committee)
        return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "pos-header-needs-body");
    const auto cert = ParsePosRoundCertSolution(header.proof.solution, true);
    const bool valve = g_con_bitcoin_anchor && PosEscapingStallAllowed(parent.m_anchor_height, header.m_anchor_height);
    if (!cert || !PosVerifyFinalCertificate(header, &parent, *cert, *committee, genesis, valve))
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-pos-finality-cert");
    if (cert->form == PosRoundCertForm::ESCAPE) {
        switch (CheckEscapingStallMtpGap(parent.m_anchor_hash, header.m_anchor_hash, parent.nHeight + 1, /*record_unverified=*/false)) {
        case EscapeStallTimeVerdict::ALLOWED: break;
        case EscapeStallTimeVerdict::UNKNOWN:
            return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "pos-escape-stall-unverifiable");
        case EscapeStallTimeVerdict::TOO_SOON:
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-pos-escape-stall-too-soon");
        }
    }
    return true;
}

bool PosAdmitPeerBlock(const BlockValidationState& header_check, bool requested, bool indexed,
                       BlockValidationState& state)
{
    if (header_check.IsValid()) return true;
    if (header_check.GetRejectReason() == "pos-header-needs-body") {
        if (requested) return true;
        return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "pos-block-unrequested",
                             "a block body this peer was not asked for, whose certificate cannot be judged yet");
    }
    if (indexed && header_check.GetResult() != BlockValidationResult::BLOCK_MUTATED) return true;
    state = header_check;
    return false;
}

bool IsEscapeBlock(const CBlockIndex* p)
{
    return p && PosFinalityActiveAt(p->nHeight) && (p->nStatus & BLOCK_POS_ESCAPE);
}

const CBlockIndex* PosAnchorParent(const CBlockIndex* p)
{
    while (IsEscapeBlock(p)) p = p->pprev;
    return p;
}

namespace {
bool Aggregate(const PosRoundCommitteeRecord& c, const PosBytes& bits, const PosBytes& sig,
               BlsDomain domain, const uint256& digest, int claimed, int threshold, PosSignatureCheck check = {})
{
    if (threshold <= 0 || c.bls.empty() || c.bls.size() != c.seats.size() || bits.size() != (c.bls.size()+7)/8) return false;
    std::vector<PosBytes> keys;
    std::set<PosBytes> unique;
    int seats = 0;
    for (size_t i = 0; i < c.bls.size(); ++i) {
        if (c.seats[i] < 1 || c.seats[i] > MAX_POS_PUBLIC_COMMITTEE_SIZE) return false;
        if (!PosBitfieldTest(bits, i)) continue;
        if (c.bls[i].size() != BLS_PK_SIZE || !unique.insert(c.bls[i]).second) return false;
        keys.push_back(c.bls[i]);
        seats += c.seats[i];
    }
    return seats >= threshold && (claimed < 0 || seats == claimed) &&
        PosBitfieldPopcount(bits) == int(keys.size()) && check(BlsFastAggregateVerifyIn(domain, keys, digest, sig));
}

} // namespace

bool PosMutatesStake(const CTxOut& out)
{
    return StakeFromTxOut(out) || DelegationFromTxOut(out) || PayoutFromTxOut(out);
}

bool PosVerifyFinalCertificate(const CBlockHeader& header, const CBlockIndex* parent,
                               const PosRoundCert& cert, const PosRoundCommitteeRecord& c,
                               const uint256& genesis, bool valve, PosSignatureCheck check)
{
    if (!parent) return false;
    const auto* s = PosScopeParent(parent);
    const uint32_t h = parent->nHeight + 1;
    const uint256 block = header.GetHash();
    const auto parts = ParsePosBlockChallenge(header.proof.challenge);
    if (!s || !parts || !parts->is_bls || h != header.block_height || c.height != int(h) ||
        c.parent != parent->GetBlockHash() || header.hashPrevBlock != c.parent ||
        c.identities.size() != c.seats.size() || c.seats.empty() || c.quorum <= 0) return false;
    const auto& witness = header.proof.pos_witness;
    if (witness.size() != (cert.form == PosRoundCertForm::QUORUM && cert.round ? 114U : 0U)) return false;
    if (cert.form == PosRoundCertForm::ESCAPE) {
        return valve && check(parts->leader.Verify(block, cert.leader_sig)) &&
            Aggregate(c, cert.bitfield, cert.agg_sig, BlsDomain::VALVE, PosValveDigest(genesis, block), cert.seats, 1, check);
    }
    const auto& scope = s->GetBlockHash();
    auto ordinary = [&](const PosRoundCert& q, const uint256& p, const uint256& b) {
        return Aggregate(c, q.bitfield, q.agg_sig, BlsDomain::PRECOMMIT,
                         PosPrecommitDigest(genesis, h, p, q.round, b), q.seats, c.quorum, check);
    };
    if (cert.form == PosRoundCertForm::QUORUM) {
        CPubKey leader = parts->leader;
        if (cert.round) {
            leader = CPubKey(witness.begin(), witness.begin()+33);
            if (!leader.IsFullyValid() || !c.IsEligibleLeader(leader)) return false;
            uint64_t total = 0;
            for (const auto& entry : c.leader_weights) if (PosIsEligibleStake(entry.second)) total += entry.second;
            uint256 beta;
            const auto alpha = PosRoundVrfAlpha(ComputePosSeed(s->m_anchor_hash, h), cert.round);
            if (!total || !check(VrfVerify(leader, alpha, {witness.data()+33, 81}, beta)) ||
                !PosRoundProposerEligible(PosRoundProposerScore(beta, c.GetLeaderWeight(leader), total))) return false;
        }
        return check(leader.Verify(PosQuorumCertHdrDigest(genesis, h, c.parent, cert.round, block, cert.bitfield, cert.agg_sig),
                             cert.leader_sig)) && ordinary(cert, c.parent, block);
    }
    PosColdConflict proof;
    if (!PosCheckColdStructure(cert, &proof) || proof.Root(genesis, h, scope) != cert.root) return false;
    int total = 0;
    for (int n : c.seats) {
        if (n < 1 || n > MAX_POS_PUBLIC_COMMITTEE_SIZE - total) return false;
        total += n;
    }
    PosCommitteeSeats seats{c.identities, c.seats, total};
    const PosSeatOwners owners(seats);
    auto revote = [&](const PosRoundCert& q, const uint256& b) {
        const auto i = PosRevoteLeaderIndex(genesis, h, s->m_anchor_hash, q.gen, q.round, owners);
        const auto digest = PosRevoteCertHdrDigest(genesis, h, scope, q.gen, q.round, b, q.root, q.bitfield, q.agg_sig);
        return check(c.identities[i].Verify(digest, q.leader_sig)) &&
            Aggregate(c, q.bitfield, q.agg_sig, BlsDomain::REVOTE_PRECOMMIT,
                      PosRevotePrecommitDigest(genesis, h, scope, q.gen, q.round, b, q.root), q.seats, c.quorum, check);
    };
    if (!revote(cert, block)) return false;
    for (const auto& citation : proof.citations) {
        if (!IsEscapeBlock(parent) && citation.parent != c.parent) return false;
        if (citation.cert.gen ? !revote(citation.cert, citation.block)
                              : !ordinary(citation.cert, citation.parent, citation.block)) return false;
    }
    return true;
}

bool PosReadArchives(const CBlock& block, PosArchives& result)
{
    result = {};
    if (block.vtx.empty()) return false;
    try {
        for (const auto& output : block.vtx[0]->vout) {
            const auto& script = output.scriptPubKey;
            if (script.empty() || script[0] != OP_RETURN) continue;
            auto pc = script.begin()+1;
            opcodetype op;
            PosBytes data;
            const bool parsed = script.GetOp(pc, op, data);
            // Also recognize a reserved tag after a truncated push length.
            if (!parsed) {
                if (script.size() < 2 || script[1] > OP_PUSHDATA4) continue;
                size_t offset = 2;
                if (script[1] >= OP_PUSHDATA1) offset += size_t{1} << (script[1] - OP_PUSHDATA1);
                if (script.size() < offset) continue;
                data.assign(script.begin()+offset, script.end());
            }
            auto tagged = [&](const char* tag, size_t len) {
                return data.size() >= len && !memcmp(data.data(), tag, len);
            };
            const bool escape = tagged("SEQESC", 6), final = tagged("SEQFIN", 6), evidence = tagged("SEQEV", 5);
            if (tagged("SEQCP", 5)) return false;
            if (!escape && !final && !evidence) continue;
            if (!parsed || pc != script.end() || !output.nValue.IsExplicit() || output.nValue.GetAmount() != 0 ||
                script.size() > (escape ? 8U : final ? 280U : 16384U) ||
                script != (CScript() << OP_RETURN << data)) return false;
            if (escape) {
                if (result.escape || data.size() != 6) return false;
                result.escape = true;
            } else if (final) {
                if (result.proof) return false;
                result.proof = PosDecode<PosArchiveFinal>({data.data()+6, data.size()-6}).proof;
            } else {
                if (!result.records.empty()) return false;
                result.records = PosDecode<PosArchiveEvidence>({data.data()+5, data.size()-5}).rows;
            }
        }
    } catch (const std::ios_base::failure&) {
        return false;
    }
    return true;
}

void PosSetArchiveMetadata(CBlockIndex& index, const PosArchives& archives)
{
    index.nStatus |= BLOCK_POS_ARCHIVES;
    if (archives.escape) index.nStatus |= BLOCK_POS_ESCAPE;
    else index.nStatus &= ~BLOCK_POS_ESCAPE;
    index.finality_epoch = index.pprev->finality_epoch + archives.escape;
    index.pos_archived_height = archives.proof ? archives.proof->height : 0;
    index.pos_archived_pairs.clear();
    for (const auto& e : archives.records) index.pos_archived_pairs.push_back(e.Identity());
}

bool ValidateSeqEvRecord(const PosEvidenceRecord& rec, int height, const CBlockIndex* parent,
                         const PosRoundCommitteeRecord& c, const uint256& genesis)
{
    if (!parent || !rec.staker.IsCompressed() || (rec.type != 1 && rec.type != 2) || !PosFinalityActiveAt(rec.height) ||
        rec.height > uint32_t(height) || height - int(rec.height) > g_pos_exclusion_heights || c.height != int(rec.height) ||
        parent->nHeight + 1 != height || !(Hash(rec.first) < Hash(rec.second))) return false;
    const auto* p = parent->GetAncestor(rec.height-1);
    if (!p || c.parent != p->GetBlockHash()) return false;
    for (auto* a = parent; a != p; a = a->pprev) {
        const auto& pairs = a->pos_archived_pairs;
        if (std::find(pairs.begin(), pairs.end(), rec.Identity()) != pairs.end()) return false;
    }
    const bool pc = rec.type == 1;
    auto verify = [&](const auto& vote, BlsDomain domain, const uint256& digest) {
        return vote.height == rec.height && vote.member < c.bls.size() && vote.member < c.identities.size() &&
               c.identities[vote.member] == rec.staker && BlsVerifyIn(domain, c.bls[vote.member], digest, vote.sig);
    };
    try {
        if (rec.first.size() == 170) {
            auto check = [&](PosVote v) {
                v.kind = pc ? PosVoteKind::PRECOMMIT : PosVoteKind::PREVOTE;
                return v.parent == c.parent && verify(v, v.Domain(), v.Digest(genesis));
            };
            auto a = PosDecode<PosVote>(rec.first);
            auto b = PosDecode<PosVote>(rec.second);
            return a.round == b.round && a.block != b.block && check(a) && check(b);
        }
        auto check = [&](const PosRevoteVote& v) {
            auto digest = pc ? PosRevotePrecommitDigest : PosRevotePrevoteDigest;
            return v.scope == PosScopeParent(p)->GetBlockHash() &&
                verify(v, pc ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::REVOTE_PREVOTE,
                       digest(genesis, v.height, v.scope, v.gen, v.round, v.block, v.root));
        };
        auto a = PosDecode<PosRevoteVote>(rec.first);
        auto b = PosDecode<PosRevoteVote>(rec.second);
        return a.round == b.round && a.gen == b.gen && (a.block != b.block || a.root != b.root) && check(a) && check(b);
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

bool PosVerifyFinalProof(const PosFinalProof& proof, const CBlockIndex* target,
                         const PosRoundCommitteeRecord& c, const uint256& genesis, PosSignatureCheck check)
{
    return target && target->pprev && PosFinalityActiveAt(target->nHeight) && !IsEscapeBlock(target) &&
        int(proof.height) == target->nHeight && proof.epoch == target->finality_epoch &&
        proof.block == target->GetBlockHash() && proof.parent == target->pprev->GetBlockHash() &&
        c.height == target->nHeight && c.parent == proof.parent && proof.signers.count == c.seats.size() &&
        Aggregate(c, proof.signers.bits, proof.sig, BlsDomain::FINAL,
                  PosFinalSigDigest(genesis, proof.height, proof.epoch, proof.block), -1, c.quorum, check);
}

bool PosValidateArchives(const CBlock& block, const CBlockUndo& undo, const CBlockIndex* parent,
                         const uint256& genesis, PosArchives& result, BlockValidationState& state,
                         bool just_check, const PosRoundCommitteeRecord* current)
{
    const int h = parent->nHeight + 1;
    if (!PosReadArchives(block, result)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-archives");
    }
    if (result.escape) {
        for (const auto& tx : block.vtx) {
            for (const auto& out : tx->vout) if (PosMutatesStake(out)) return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-escape-stake");
        }
        for (const auto& tx : undo.vtxundo) {
            for (const auto& coin : tx.vprevout) if (PosMutatesStake(coin.out)) return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-escape-spend");
        }
    }
    if (result.proof) {
        auto& f = *result.proof;
        if (f.height >= uint32_t(h) || !PosFinalityActiveAt(f.height)) return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-seqfin-height");
        auto* target = parent->GetAncestor(f.height);
        for (auto* a = parent; a != target; a = a->pprev) {
            if (a->pos_archived_height == f.height) return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "duplicate-seqfin");
        }
        f.parent = target->pprev->GetBlockHash();
        f.chain.ancestor = f.block;
        const auto c = PosRoundCommitteeOf(f.parent);
        if (!c) return state.Error("missing final proof committee, reindex required");
        if (!PosVerifyFinalProof(f, target, *c, genesis)) return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-seqfin");
    }
    for (const auto& e : result.records) {
        if (e.height > uint32_t(h) || !PosFinalityActiveAt(e.height) || h - int(e.height) > g_pos_exclusion_heights)
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-seqev-height");
        const auto c = current && e.height == uint32_t(h) ? std::make_optional(*current) :
            PosRoundCommitteeOf(parent->GetAncestor(e.height-1)->GetBlockHash());
        if (!c) return state.Error("missing evidence committee, reindex required");
        if (!ValidateSeqEvRecord(e, h, parent, *c, genesis)) return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-seqev");
    }
    if (just_check) {
        const auto& solution = block.proof.solution;
        if (solution.empty()) return true;
        // A proposal can carry a single canonical staging signature.
        auto pc = solution.begin();
        opcodetype op;
        PosBytes signature;
        if (solution.GetOp(pc, op, signature) && pc == solution.end() &&
            IsStrictLowSEcdsaSignature(signature) && solution == (CScript{} << signature)) return true;
    }
    const auto cert = ParsePosRoundCertSolution(block.proof.solution, true);
    if (!cert || result.escape != (cert->form == PosRoundCertForm::ESCAPE))
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-pos-archive-form");
    return true;
}
