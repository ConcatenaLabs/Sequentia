// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>
#include <coins.h>
#include <primitives/block.h>
#include <txdb.h>
#include <txmempool.h>
#include <issuance.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <streams.h>
#include <supervision.h>
#include <util/strencodings.h>

#include <test/util/setup_common.h>

#include <univalue.h>

#include <optional>

#include <boost/test/unit_test.hpp>

//! Supervised assets exist only on elements-mode chains, and CTxOut serializes
//! differently there, so the whole suite needs a chain that has assets at all.
struct SupervisionSetup : public TestingSetup {
    SupervisionSetup() : TestingSetup("custom") {}
};

BOOST_FIXTURE_TEST_SUITE(supervision_tests, SupervisionSetup)

static XOnlyPubKey MakeKey(uint8_t seed)
{
    CKey key;
    unsigned char bytes[32];
    memset(bytes, seed, sizeof(bytes));
    key.Set(bytes, bytes + 32, true);
    BOOST_REQUIRE(key.IsValid());
    return XOnlyPubKey(key.GetPubKey());
}

static SupervisionDescriptor MakeDescriptor()
{
    SupervisionDescriptor desc;
    desc.operational_key = MakeKey(1);
    desc.recovery_key = MakeKey(2);
    return desc;
}

static const COutPoint ISSUANCE_PREVOUT{uint256S("0x01"), 0};
static const uint256 CONTRACT_HASH{uint256S("0x02")};

//! A transaction that satisfies every supervised-issuance rule, for the tests
//! below to break one rule at a time.
static CMutableTransaction MakeSupervisedIssuance(const SupervisionDescriptor& desc,
                                                  SupervisionDeclaration& decl)
{
    uint256 entropy;
    GenerateSupervisedAssetEntropy(entropy, ISSUANCE_PREVOUT, CONTRACT_HASH, desc);
    CAsset asset, token;
    CalculateAsset(asset, entropy);
    CalculateReissuanceToken(token, entropy, false);

    decl.asset = asset;
    decl.descriptor = desc;

    CMutableTransaction tx;
    tx.vin.emplace_back(ISSUANCE_PREVOUT);
    tx.vin[0].assetIssuance.assetEntropy = CONTRACT_HASH;
    tx.vin[0].assetIssuance.nAmount = CConfidentialValue(1000);
    tx.vin[0].assetIssuance.nInflationKeys = CConfidentialValue(1);

    tx.vout.emplace_back(asset, CConfidentialValue(1000), CScript() << OP_TRUE);
    tx.vout.emplace_back(token, CConfidentialValue(1), CScript() << OP_TRUE);
    tx.vout.emplace_back(asset, CConfidentialValue(0), BuildSupervisionScript(asset, desc));
    return tx;
}

//! A descriptor must survive the round trip through the declaration output byte
//! for byte. The asset id commits to these bytes, so a parser that accepted a
//! second encoding of the same descriptor would let one asset be described two
//! ways.
BOOST_AUTO_TEST_CASE(declaration_roundtrips_through_its_output)
{
    const SupervisionDescriptor desc = MakeDescriptor();
    const CAsset asset(uint256S("0xabc"));
    const CScript script = BuildSupervisionScript(asset, desc);

    const auto parsed = ParseSupervisionScript(script);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK(parsed->descriptor == desc);
    BOOST_CHECK(parsed->asset == asset);
}

//! The load-bearing property of the script's shape. A leading OP_RETURN would
//! be pruned by CCoinsViewCache::AddCoin on sight, and the supervised-asset set
//! has to be recoverable from the UTXO set so it can be rebuilt at startup and
//! inverted on reorg. Trailing, the script still fails every execution.
BOOST_AUTO_TEST_CASE(declaration_output_is_kept_in_the_utxo_set)
{
    const CScript script = BuildSupervisionScript(CAsset(uint256S("0xabc")), MakeDescriptor());
    BOOST_CHECK(!script.IsUnspendable());
    BOOST_CHECK(script.back() == OP_RETURN);
}

BOOST_AUTO_TEST_CASE(non_declaration_scripts_are_not_mistaken_for_one)
{
    const SupervisionDescriptor desc = MakeDescriptor();
    const CAsset asset(uint256S("0xabc"));

    BOOST_CHECK(!ParseSupervisionScript(CScript()).has_value());
    BOOST_CHECK(!ParseSupervisionScript(CScript() << OP_RETURN).has_value());
    // Right shape, wrong marker.
    BOOST_CHECK(!ParseSupervisionScript(CScript()
                                        << std::vector<unsigned char>{'N', 'O', 'P', 'E'} << OP_DROP)
                     .has_value());
    // A staking-family record must never parse as a declaration, or one
    // registry would read another's records.
    BOOST_CHECK(!ParseSupervisionScript(CScript()
                                        << std::vector<unsigned char>{'S', 'E', 'Q', 'D', 'E', 'L'}
                                        << OP_DROP)
                     .has_value());

    // Trailing data after a well-formed declaration is a second encoding of the
    // same thing; refuse it, because the asset id commits to one.
    CScript trailing = BuildSupervisionScript(asset, desc);
    trailing << std::vector<unsigned char>{0xff};
    BOOST_CHECK(!ParseSupervisionScript(trailing).has_value());

    // A null asset names nothing.
    BOOST_CHECK(!ParseSupervisionScript(BuildSupervisionScript(CAsset(), desc)).has_value());
}

//! Both keys must be real and distinct, and no reserved bit may be claimed.
//! These are checked at issuance because the descriptor is in the asset id: a
//! malformed one cannot be repaired, only abandoned.
BOOST_AUTO_TEST_CASE(descriptor_validation_rejects_the_unusable)
{
    std::string err;

    SupervisionDescriptor good = MakeDescriptor();
    BOOST_CHECK(ValidateSupervisionDescriptor(good, err));

    SupervisionDescriptor same_keys = MakeDescriptor();
    same_keys.recovery_key = same_keys.operational_key;
    BOOST_CHECK(!ValidateSupervisionDescriptor(same_keys, err));

    // PAUSE is implemented, so it may be claimed...
    SupervisionDescriptor pause_bit = MakeDescriptor();
    pause_bit.feature_bits = SUPERVISION_FEATURE_PAUSE;
    BOOST_CHECK(ValidateSupervisionDescriptor(pause_bit, err));

    // ...but the two that are not built stay refused, so their meaning stays
    // free. An asset claiming a capability nothing enforces would be a
    // permanent lie: the bits are in the asset id and cannot be corrected.
    SupervisionDescriptor reserved_bit = MakeDescriptor();
    reserved_bit.feature_bits = SUPERVISION_FEATURE_TOTAL;
    BOOST_CHECK(!ValidateSupervisionDescriptor(reserved_bit, err));

    SupervisionDescriptor whitelist_bit = MakeDescriptor();
    whitelist_bit.feature_bits = SUPERVISION_FEATURE_WHITELIST;
    BOOST_CHECK(!ValidateSupervisionDescriptor(whitelist_bit, err));

    SupervisionDescriptor unknown_bit = MakeDescriptor();
    unknown_bit.feature_bits = 0x8000;
    BOOST_CHECK(!ValidateSupervisionDescriptor(unknown_bit, err));

    SupervisionDescriptor bad_version = MakeDescriptor();
    bad_version.version = SUPERVISION_VERSION + 1;
    BOOST_CHECK(!ValidateSupervisionDescriptor(bad_version, err));
}

//! The whole point of committing the descriptor: a supervised asset is a
//! different asset from the unsupervised one it would otherwise have been, and
//! changing any committed field changes the asset again. This is what makes
//! supervision impossible to add, remove or alter after issuance.
BOOST_AUTO_TEST_CASE(descriptor_changes_the_asset_id)
{
    const SupervisionDescriptor desc = MakeDescriptor();

    uint256 plain_entropy;
    GenerateAssetEntropy(plain_entropy, ISSUANCE_PREVOUT, CONTRACT_HASH);
    CAsset plain_asset, plain_token;
    CalculateAsset(plain_asset, plain_entropy);
    CalculateReissuanceToken(plain_token, plain_entropy, false);

    uint256 sup_entropy;
    GenerateSupervisedAssetEntropy(sup_entropy, ISSUANCE_PREVOUT, CONTRACT_HASH, desc);
    CAsset sup_asset, sup_token;
    CalculateAsset(sup_asset, sup_entropy);
    CalculateReissuanceToken(sup_token, sup_entropy, false);

    BOOST_CHECK(sup_entropy != plain_entropy);
    BOOST_CHECK(sup_asset != plain_asset);
    // The token descends from the same entropy, so it is bound too, for free.
    BOOST_CHECK(sup_token != plain_token);

    // Rotating the operational key at issuance yields a different asset, which
    // is why rotation needs its own on-chain mechanism rather than a re-issue.
    SupervisionDescriptor other = desc;
    other.operational_key = MakeKey(3);
    uint256 other_entropy;
    GenerateSupervisedAssetEntropy(other_entropy, ISSUANCE_PREVOUT, CONTRACT_HASH, other);
    BOOST_CHECK(other_entropy != sup_entropy);

    // The recovery key is committed just as firmly.
    SupervisionDescriptor other_recovery = desc;
    other_recovery.recovery_key = MakeKey(4);
    uint256 other_recovery_entropy;
    GenerateSupervisedAssetEntropy(other_recovery_entropy, ISSUANCE_PREVOUT, CONTRACT_HASH,
                                   other_recovery);
    BOOST_CHECK(other_recovery_entropy != sup_entropy);

    // Derivation is deterministic.
    uint256 again;
    GenerateSupervisedAssetEntropy(again, ISSUANCE_PREVOUT, CONTRACT_HASH, desc);
    BOOST_CHECK(again == sup_entropy);
}

//! Pinned vectors. These are not a restatement of the code: an asset id is
//! permanent, so any refactor that changes a byte of the descriptor encoding or
//! the entropy construction renames every supervised asset ever issued and
//! orphans its holders. That failure is silent without this test.
BOOST_AUTO_TEST_CASE(derivation_vectors_are_pinned)
{
    const SupervisionDescriptor desc = MakeDescriptor();

    BOOST_CHECK_EQUAL(HexStr(desc.operational_key),
                      "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f");
    BOOST_CHECK_EQUAL(HexStr(desc.recovery_key),
                      "4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766");

    // version(1) || feature_bits(2, LE) || operational(32) || recovery(32)
    std::vector<unsigned char> encoded;
    CVectorWriter(SER_NETWORK, PROTOCOL_VERSION, encoded, 0, desc);
    BOOST_CHECK_EQUAL(encoded.size(), SUPERVISION_DESCRIPTOR_SIZE);
    BOOST_CHECK_EQUAL(HexStr(encoded),
                      "0100001b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"
                      "4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766");

    BOOST_CHECK_EQUAL(SupervisionDescriptorHash(desc).GetHex(),
                      "65d9d215734fdb77f8b58a40a48489e79523c2bf6986170c4020b8b5181ac1c6");

    uint256 entropy;
    GenerateSupervisedAssetEntropy(entropy, ISSUANCE_PREVOUT, CONTRACT_HASH, desc);
    BOOST_CHECK_EQUAL(entropy.GetHex(),
                      "459bff71b8ea611b8eb06e0a3594177478465a94c17586fae464a2a5daaad516");

    CAsset asset, token;
    CalculateAsset(asset, entropy);
    CalculateReissuanceToken(token, entropy, false);
    BOOST_CHECK_EQUAL(asset.GetHex(),
                      "22f416a1580c768b6cbb35d173530a22cbc5160201f6c5882fedb3ecac786224");
    BOOST_CHECK_EQUAL(token.GetHex(),
                      "e78d2c59026e8860f60a3b9b250c2c8f3d5ff05f71acbd35b292c72060de0e9a");
}

//! One declaration governs one asset, so a second has nothing to govern.
BOOST_AUTO_TEST_CASE(two_declarations_in_one_transaction_are_malformed)
{
    SupervisionDeclaration decl;
    const SupervisionDescriptor desc = MakeDescriptor();
    CMutableTransaction tx = MakeSupervisedIssuance(desc, decl);

    bool malformed = false;
    const auto one = SupervisionFromTx(CTransaction(tx), malformed);
    BOOST_REQUIRE(one.has_value());
    BOOST_CHECK(!malformed);
    BOOST_CHECK(*one == decl);

    SupervisionDescriptor other = desc;
    other.operational_key = MakeKey(5);
    tx.vout.emplace_back(decl.asset, CConfidentialValue(0),
                         BuildSupervisionScript(decl.asset, other));
    BOOST_CHECK(!SupervisionFromTx(CTransaction(tx), malformed).has_value());
    BOOST_CHECK(malformed);

    // A transaction with no declaration is the ordinary case, not an error.
    CMutableTransaction plain;
    plain.vout.emplace_back(CAsset(), CConfidentialValue(0), CScript() << OP_TRUE);
    BOOST_CHECK(!SupervisionFromTx(CTransaction(plain), malformed).has_value());
    BOOST_CHECK(!malformed);
}

BOOST_AUTO_TEST_CASE(supervised_issuance_accepts_a_well_formed_transaction)
{
    SupervisionDeclaration decl;
    const CMutableTransaction tx = MakeSupervisedIssuance(MakeDescriptor(), decl);

    uint256 entropy;
    std::string err;
    BOOST_CHECK_MESSAGE(CheckSupervisedIssuance(CTransaction(tx), decl, entropy, err), err);

    CAsset derived;
    CalculateAsset(derived, entropy);
    BOOST_CHECK(derived == decl.asset);
}

//! A declaration cannot lie about its own terms, because the asset id is
//! derived over them: claim a different key and you have named an asset the
//! issuance did not create.
BOOST_AUTO_TEST_CASE(supervised_issuance_rejects_a_declaration_that_lies)
{
    SupervisionDeclaration decl;
    const SupervisionDescriptor desc = MakeDescriptor();
    CMutableTransaction tx = MakeSupervisedIssuance(desc, decl);

    SupervisionDescriptor forged = desc;
    forged.operational_key = MakeKey(6);
    SupervisionDeclaration forged_decl{decl.asset, forged};
    tx.vout.back() = CTxOut(decl.asset, CConfidentialValue(0),
                            BuildSupervisionScript(decl.asset, forged));

    uint256 entropy;
    std::string err;
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(tx), forged_decl, entropy, err));

    // Naming some other asset fails the same way.
    const SupervisionDeclaration wrong_asset{CAsset(uint256S("0xdead")), desc};
    tx.vout.back() = CTxOut(wrong_asset.asset, CConfidentialValue(0),
                            BuildSupervisionScript(wrong_asset.asset, desc));
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(tx), wrong_asset, entropy, err));
}

//! Alberto's point 3: seize and burn are never consensus machinery, so they
//! fall out economically as freeze-as-burn and freeze-plus-reissue-as-seize.
//! Reissuability is the enabling condition, so an asset that cannot be reissued
//! must not be able to call itself supervised.
BOOST_AUTO_TEST_CASE(supervised_issuance_requires_reissuance_tokens)
{
    SupervisionDeclaration decl;
    CMutableTransaction tx = MakeSupervisedIssuance(MakeDescriptor(), decl);
    tx.vin[0].assetIssuance.nInflationKeys = CConfidentialValue(0);

    uint256 entropy;
    std::string err;
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(tx), decl, entropy, err));
}

//! Consensus cannot read a blinded output's asset, so a supervised asset in one
//! would be unfreezable and unauditable. It has to be every output, not merely
//! the supervised ones, because which asset a blinded output carries is exactly
//! what cannot be determined.
BOOST_AUTO_TEST_CASE(supervised_issuance_rejects_blinded_outputs)
{
    SupervisionDeclaration decl;
    const SupervisionDescriptor desc = MakeDescriptor();
    uint256 entropy;
    std::string err;

    // Prefix 10 or 11 marks a confidential asset commitment; 8 or 9, a value.
    CMutableTransaction blinded_asset = MakeSupervisedIssuance(desc, decl);
    blinded_asset.vout[0].nAsset.vchCommitment.assign(33, 0x00);
    blinded_asset.vout[0].nAsset.vchCommitment[0] = 10;
    BOOST_REQUIRE(blinded_asset.vout[0].nAsset.IsCommitment());
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(blinded_asset), decl, entropy, err));

    CMutableTransaction blinded_value = MakeSupervisedIssuance(desc, decl);
    blinded_value.vout[0].nValue.vchCommitment.assign(33, 0x00);
    blinded_value.vout[0].nValue.vchCommitment[0] = 8;
    BOOST_REQUIRE(blinded_value.vout[0].nValue.IsCommitment());
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(blinded_value), decl, entropy, err));

    CMutableTransaction blinded_issuance = MakeSupervisedIssuance(desc, decl);
    blinded_issuance.vin[0].assetIssuance.nAmount.vchCommitment.assign(33, 0x00);
    blinded_issuance.vin[0].assetIssuance.nAmount.vchCommitment[0] = 8;
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(blinded_issuance), decl, entropy, err));
}

BOOST_AUTO_TEST_CASE(supervised_issuance_rejects_structural_mistakes)
{
    SupervisionDeclaration decl;
    const SupervisionDescriptor desc = MakeDescriptor();
    uint256 entropy;
    std::string err;

    // A declaration with nothing to declare.
    CMutableTransaction no_issuance = MakeSupervisedIssuance(desc, decl);
    no_issuance.vin[0].assetIssuance.SetNull();
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(no_issuance), decl, entropy, err));

    // Two issuances, one declaration: no honest answer to which it governs.
    CMutableTransaction two_issuances = MakeSupervisedIssuance(desc, decl);
    two_issuances.vin.emplace_back(COutPoint(uint256S("0x03"), 1));
    two_issuances.vin[1].assetIssuance.assetEntropy = CONTRACT_HASH;
    two_issuances.vin[1].assetIssuance.nAmount = CConfidentialValue(5);
    two_issuances.vin[1].assetIssuance.nInflationKeys = CConfidentialValue(1);
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(two_issuances), decl, entropy, err));

    // The declaration output is unspendable, so anything it carries is burnt.
    CMutableTransaction funded_declaration = MakeSupervisedIssuance(desc, decl);
    funded_declaration.vout.back().nValue = CConfidentialValue(500);
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(funded_declaration), decl, entropy, err));

    // A descriptor that could never have been produced honestly.
    SupervisionDescriptor same_keys = desc;
    same_keys.recovery_key = same_keys.operational_key;
    SupervisionDeclaration bad_decl;
    CMutableTransaction bad_keys = MakeSupervisedIssuance(same_keys, bad_decl);
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(bad_keys), bad_decl, entropy, err));
}

//! The gate is what keeps a node that has crossed the activation height and one
//! that has not on the same chain: below it a declaration is inert data and the
//! issuance derives plainly, which is what a node without this code does.
BOOST_AUTO_TEST_CASE(activation_gate_follows_the_height)
{
    const int saved = g_supervision_height;

    g_supervision_height = 0;
    BOOST_CHECK(!SupervisionActive(0));
    BOOST_CHECK(!SupervisionActive(1000000));

    g_supervision_height = 100;
    BOOST_CHECK(!SupervisionActive(99));
    BOOST_CHECK(SupervisionActive(100));
    BOOST_CHECK(SupervisionActive(101));

    g_supervision_height = saved;
}

/* ---------------------------------------------------------------------------
 * Records: freezing, unfreezing and rotation.
 * ------------------------------------------------------------------------ */

static CKey MakePrivKey(uint8_t seed)
{
    CKey key;
    unsigned char bytes[32];
    memset(bytes, seed, sizeof(bytes));
    key.Set(bytes, bytes + 32, true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

static const COutPoint RECORD_INPUT{uint256S("0x11"), 3};

//! A signed record of the given kind, as an issuer would build it.
static SupervisionRecord SignRecord(SupervisionRecordKind kind, const CAsset& asset,
                                    const uint256& target, const XOnlyPubKey& old_key,
                                    const CKey& signer, const COutPoint& first_input)
{
    SupervisionRecord record;
    record.kind = kind;
    record.asset = asset;
    record.target = target;
    record.old_key = old_key;
    const uint256 sighash = SupervisionRecordSigHash(record, first_input);
    record.signature.resize(64);
    BOOST_REQUIRE(signer.SignSchnorr(sighash, record.signature, nullptr, uint256()));
    return record;
}

static CMutableTransaction RecordTx(const SupervisionRecord& record)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(RECORD_INPUT);
    tx.vout.emplace_back(record.asset, CConfidentialValue(0),
                         BuildSupervisionRecordScript(record));
    return tx;
}

//! Put one supervised asset in a registry under the given keys.
static SupervisionDeclaration RegisterAsset(SupervisionRegistry& registry, const CKey& op,
                                            const CKey& rec)
{
    SupervisionDeclaration decl;
    decl.descriptor.operational_key = XOnlyPubKey(op.GetPubKey());
    decl.descriptor.recovery_key = XOnlyPubKey(rec.GetPubKey());
    uint256 entropy;
    GenerateSupervisedAssetEntropy(entropy, ISSUANCE_PREVOUT, CONTRACT_HASH, decl.descriptor);
    CalculateAsset(decl.asset, entropy);
    registry.AddAsset(decl);
    return decl;
}

BOOST_AUTO_TEST_CASE(record_roundtrips_through_its_output)
{
    const CKey op = MakePrivKey(11);
    const SupervisionRecord freeze =
        SignRecord(SupervisionRecordKind::FREEZE, CAsset(uint256S("0xaa")), uint256S("0xbb"),
                   XOnlyPubKey(), op, RECORD_INPUT);

    const CScript script = BuildSupervisionRecordScript(freeze);
    const auto parsed = ParseSupervisionRecordScript(script);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK(parsed->kind == freeze.kind);
    BOOST_CHECK(parsed->asset == freeze.asset);
    BOOST_CHECK(parsed->target == freeze.target);
    BOOST_CHECK(parsed->signature == freeze.signature);
    // Retained in the UTXO set, like a declaration and for the same reason: the
    // freeze set is a function of the UTXO set and cannot be if it is pruned.
    BOOST_CHECK(!script.IsUnspendable());

    const SupervisionRecord rotation =
        SignRecord(SupervisionRecordKind::ROTATE_OPERATIONAL, CAsset(uint256S("0xaa")),
                   SupervisionKeyAsTarget(XOnlyPubKey(MakePrivKey(12).GetPubKey())), XOnlyPubKey(op.GetPubKey()),
                   op, RECORD_INPUT);
    const auto parsed_rot = ParseSupervisionRecordScript(BuildSupervisionRecordScript(rotation));
    BOOST_REQUIRE(parsed_rot.has_value());
    BOOST_CHECK(parsed_rot->old_key == rotation.old_key);
    BOOST_CHECK(parsed_rot->NewKey() == rotation.NewKey());

    // An unknown kind is not forward compatibility; it is a record whose
    // meaning this node cannot know, so it must not parse.
    BOOST_CHECK(!ParseSupervisionRecordScript(CScript() << SUPERVISION_RECORD_MARKER << OP_DROP
                                                        << (int64_t)9 << OP_DROP)
                     .has_value());
}

//! The rule that makes a record authoritative. Anyone can put a record-shaped
//! output in a transaction; only a signature by the asset's current key gets it
//! admitted.
BOOST_AUTO_TEST_CASE(records_need_the_current_key)
{
    SupervisionRegistry registry;
    const CKey op = MakePrivKey(21), rec = MakePrivKey(22), stranger = MakePrivKey(23);
    const SupervisionDeclaration decl = RegisterAsset(registry, op, rec);
    const uint256 target = uint256S("0xbeef");
    std::string err;

    const auto good = SignRecord(SupervisionRecordKind::FREEZE, decl.asset, target, XOnlyPubKey(),
                                 op, RECORD_INPUT);
    BOOST_CHECK_MESSAGE(CheckSupervisionRecords(CTransaction(RecordTx(good)), registry, err), err);

    // Signed by somebody else.
    const auto forged = SignRecord(SupervisionRecordKind::FREEZE, decl.asset, target,
                                   XOnlyPubKey(), stranger, RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(forged)), registry, err));

    // Signed by the RECOVERY key, which may rotate but must never freeze.
    const auto by_recovery = SignRecord(SupervisionRecordKind::FREEZE, decl.asset, target,
                                        XOnlyPubKey(), rec, RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(by_recovery)), registry, err));

    // An asset nobody declared supervised.
    const auto unknown_asset = SignRecord(SupervisionRecordKind::FREEZE, CAsset(uint256S("0xdead")),
                                          target, XOnlyPubKey(), op, RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(unknown_asset)), registry, err));

    // The signature binds the transaction's first input, so it cannot be lifted
    // off the chain and replayed to re-freeze what the issuer unfroze.
    CMutableTransaction replayed = RecordTx(good);
    replayed.vin[0].prevout = COutPoint(uint256S("0x99"), 1);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(replayed), registry, err));
}

//! Alberto's point 2, the asymmetry that makes two keys worth having: the
//! operational key cannot rotate anything, not even itself, so a thief who has
//! it can grief but can never take the authority away from its owner.
BOOST_AUTO_TEST_CASE(only_the_recovery_key_rotates)
{
    SupervisionRegistry registry;
    const CKey op = MakePrivKey(31), rec = MakePrivKey(32), fresh = MakePrivKey(33);
    const SupervisionDeclaration decl = RegisterAsset(registry, op, rec);
    const XOnlyPubKey old_op(op.GetPubKey()), new_op(fresh.GetPubKey());
    std::string err;

    const auto by_operational = SignRecord(SupervisionRecordKind::ROTATE_OPERATIONAL, decl.asset,
                                           SupervisionKeyAsTarget(new_op), old_op, op, RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(by_operational)), registry, err));

    const auto by_recovery = SignRecord(SupervisionRecordKind::ROTATE_OPERATIONAL, decl.asset,
                                        SupervisionKeyAsTarget(new_op), old_op, rec, RECORD_INPUT);
    BOOST_CHECK_MESSAGE(CheckSupervisionRecords(CTransaction(RecordTx(by_recovery)), registry, err),
                        err);

    // Naming a key that is not the current one is a stale rotation.
    const auto stale = SignRecord(SupervisionRecordKind::ROTATE_OPERATIONAL, decl.asset,
                                  SupervisionKeyAsTarget(new_op), XOnlyPubKey(MakePrivKey(34).GetPubKey()), rec,
                                  RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(stale)), registry, err));

    // Rotating the operational key onto the recovery key would collapse the
    // separation the two keys exist to create.
    const auto collapse =
        SignRecord(SupervisionRecordKind::ROTATE_OPERATIONAL, decl.asset,
                   SupervisionKeyAsTarget(XOnlyPubKey(rec.GetPubKey())), old_op, rec, RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(collapse)), registry, err));

    BOOST_REQUIRE(registry.Rotate(decl.asset, true, old_op, new_op));
    // ...and after the rotation the old key signs nothing.
    const auto after = SignRecord(SupervisionRecordKind::FREEZE, decl.asset, uint256S("0x1"),
                                  XOnlyPubKey(), op, RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(after)), registry, err));
    const auto after_new = SignRecord(SupervisionRecordKind::FREEZE, decl.asset, uint256S("0x1"),
                                      XOnlyPubKey(), fresh, RECORD_INPUT);
    BOOST_CHECK_MESSAGE(CheckSupervisionRecords(CTransaction(RecordTx(after_new)), registry, err),
                        err);
}

//! THE UNFREEZE TRAP. After a rotation a stolen old key must not be able to
//! lift the freezes it set, or rotating after a compromise achieves nothing.
BOOST_AUTO_TEST_CASE(unfreeze_needs_the_current_key_not_the_records_own)
{
    SupervisionRegistry registry;
    const CKey op = MakePrivKey(41), rec = MakePrivKey(42), fresh = MakePrivKey(43);
    const SupervisionDeclaration decl = RegisterAsset(registry, op, rec);
    const uint256 target = uint256S("0xcafe");
    std::string err;

    const auto record = SignRecord(SupervisionRecordKind::FREEZE, decl.asset, target, XOnlyPubKey(),
                                   op, RECORD_INPUT);
    const CTxOut record_out(decl.asset, CConfidentialValue(0),
                            BuildSupervisionRecordScript(record));
    const COutPoint record_outpoint(uint256S("0x77"), 0);

    const uint256 sighash = SupervisionUnfreezeSigHash(record_outpoint, decl.asset, target);
    std::vector<unsigned char> sig(64);
    BOOST_REQUIRE(op.SignSchnorr(sighash, sig, nullptr, uint256()));

    CTxIn input(record_outpoint);
    input.scriptSig = CScript() << sig;
    BOOST_CHECK_MESSAGE(CheckSupervisionRecordSpend(input, record_out, registry, err), err);

    // Rotate, and the very same spend stops working: the record still names the
    // old key in its own bytes, but consensus asks the registry.
    BOOST_REQUIRE(registry.Rotate(decl.asset, true, XOnlyPubKey(op.GetPubKey()),
                                  XOnlyPubKey(fresh.GetPubKey())));
    BOOST_CHECK(!CheckSupervisionRecordSpend(input, record_out, registry, err));

    // The new key can.
    std::vector<unsigned char> new_sig(64);
    BOOST_REQUIRE(fresh.SignSchnorr(sighash, new_sig, nullptr, uint256()));
    CTxIn new_input(record_outpoint);
    new_input.scriptSig = CScript() << new_sig;
    BOOST_CHECK_MESSAGE(CheckSupervisionRecordSpend(new_input, record_out, registry, err), err);

    // A signature for a different record does not travel.
    const uint256 other_sighash =
        SupervisionUnfreezeSigHash(COutPoint(uint256S("0x78"), 0), decl.asset, target);
    std::vector<unsigned char> other_sig(64);
    BOOST_REQUIRE(fresh.SignSchnorr(other_sighash, other_sig, nullptr, uint256()));
    CTxIn wrong_input(record_outpoint);
    wrong_input.scriptSig = CScript() << other_sig;
    BOOST_CHECK(!CheckSupervisionRecordSpend(wrong_input, record_out, registry, err));

    // No signature at all.
    CTxIn bare(record_outpoint);
    BOOST_CHECK(!CheckSupervisionRecordSpend(bare, record_out, registry, err));
}

//! A rotation is a statement about the past. Spending one would erase it from
//! the UTXO set and take the key change with it, leaving the registry
//! unrebuildable.
BOOST_AUTO_TEST_CASE(rotation_records_cannot_be_spent)
{
    SupervisionRegistry registry;
    const CKey op = MakePrivKey(51), rec = MakePrivKey(52), fresh = MakePrivKey(53);
    const SupervisionDeclaration decl = RegisterAsset(registry, op, rec);
    std::string err;

    const auto rotation = SignRecord(SupervisionRecordKind::ROTATE_OPERATIONAL, decl.asset,
                                     SupervisionKeyAsTarget(XOnlyPubKey(fresh.GetPubKey())),
                                     XOnlyPubKey(op.GetPubKey()), rec, RECORD_INPUT);
    const CTxOut out(decl.asset, CConfidentialValue(0),
                     BuildSupervisionRecordScript(rotation));
    CTxIn input(COutPoint(uint256S("0x77"), 0));
    input.scriptSig = CScript() << std::vector<unsigned char>(64, 0x00);
    BOOST_CHECK(!CheckSupervisionRecordSpend(input, out, registry, err));
}

//! The registry must be an EXACT function of the UTXO set: two records may name
//! one target, and the freeze lifts only when the last of them is spent.
BOOST_AUTO_TEST_CASE(freezes_are_counted_not_set)
{
    SupervisionRegistry registry;
    const SupervisionDeclaration decl = RegisterAsset(registry, MakePrivKey(61), MakePrivKey(62));
    const uint256 target = uint256S("0x5150");

    BOOST_CHECK(!registry.IsFrozen(decl.asset, target));
    registry.AddFreeze(decl.asset, target);
    registry.AddFreeze(decl.asset, target);
    BOOST_CHECK(registry.IsFrozen(decl.asset, target));
    registry.SubFreeze(decl.asset, target);
    BOOST_CHECK(registry.IsFrozen(decl.asset, target));
    registry.SubFreeze(decl.asset, target);
    BOOST_CHECK(!registry.IsFrozen(decl.asset, target));
    // Erased, not left at zero, so the map does not grow without bound.
    BOOST_CHECK(registry.FrozenTargets(decl.asset).empty());

    // An unsupervised asset is never frozen, and saying so must not create it.
    registry.AddFreeze(CAsset(uint256S("0xdead")), target);
    BOOST_CHECK(!registry.IsFrozen(CAsset(uint256S("0xdead")), target));
}

//! The record script must actually execute, and leave a CLEAN stack.
//!
//! This is the test that justifies the OP_2DROP. A record ending OP_DROP
//! OP_TRUE would satisfy consensus and leave two items on the stack, failing
//! SCRIPT_VERIFY_CLEANSTACK, so every unfreeze would be a valid transaction
//! that no node relays -- indistinguishable, in practice, from a freeze that
//! cannot be lifted.
BOOST_AUTO_TEST_CASE(unfreeze_spend_executes_under_standard_flags)
{
    const CKey op = MakePrivKey(71);
    const SupervisionRecord record =
        SignRecord(SupervisionRecordKind::FREEZE, CAsset(uint256S("0xaa")), uint256S("0xbb"),
                   XOnlyPubKey(), op, RECORD_INPUT);
    const CScript record_script = BuildSupervisionRecordScript(record);

    ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
    const CScriptWitness empty_witness;

    // Exactly one item: passes, with nothing left over.
    const CScript one_item = CScript() << std::vector<unsigned char>(64, 0x01);
    BOOST_CHECK_MESSAGE(VerifyScript(one_item, record_script, &empty_witness,
                                     STANDARD_SCRIPT_VERIFY_FLAGS, BaseSignatureChecker(), &serror),
                        ScriptErrorString(serror));

    // No item: the OP_2DROP has nothing to remove, so the output cannot be
    // spent by accident or by a transaction that forgot the signature.
    BOOST_CHECK(!VerifyScript(CScript(), record_script, &empty_witness,
                              STANDARD_SCRIPT_VERIFY_FLAGS, BaseSignatureChecker(), &serror));

    // Two items: valid script, dirty stack, so it would never relay. Refusing
    // it here keeps one encoding of an unfreeze, matching the consensus check.
    const CScript two_items = CScript() << std::vector<unsigned char>(64, 0x01)
                                        << std::vector<unsigned char>(64, 0x02);
    BOOST_CHECK(!VerifyScript(two_items, record_script, &empty_witness,
                              STANDARD_SCRIPT_VERIFY_FLAGS, BaseSignatureChecker(), &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_CLEANSTACK);

    // And a declaration is unspendable however it is approached.
    const CScript declaration =
        BuildSupervisionScript(CAsset(uint256S("0xabc")), MakeDescriptor());
    BOOST_CHECK(!VerifyScript(one_item, declaration, &empty_witness,
                              STANDARD_SCRIPT_VERIFY_FLAGS, BaseSignatureChecker(), &serror));
}

//! A record output must be denominated in the asset it governs, carrying zero.
//! The dust rule applies only to the fee asset, so a record denominated in the
//! policy asset would be dust and would never relay: a freeze the issuer could
//! sign and never publish.
BOOST_AUTO_TEST_CASE(record_outputs_carry_zero_of_their_own_asset)
{
    SupervisionRegistry registry;
    const CKey op = MakePrivKey(81), rec = MakePrivKey(82);
    const SupervisionDeclaration decl = RegisterAsset(registry, op, rec);
    const auto record = SignRecord(SupervisionRecordKind::FREEZE, decl.asset, uint256S("0x1234"),
                                   XOnlyPubKey(), op, RECORD_INPUT);
    std::string err;

    BOOST_CHECK_MESSAGE(CheckSupervisionRecords(CTransaction(RecordTx(record)), registry, err),
                        err);

    CMutableTransaction other_asset = RecordTx(record);
    other_asset.vout[0].nAsset = CConfidentialAsset(CAsset(uint256S("0xfee")));
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(other_asset), registry, err));

    CMutableTransaction funded = RecordTx(record);
    funded.vout[0].nValue = CConfidentialValue(1);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(funded), registry, err));

    CMutableTransaction blinded = RecordTx(record);
    blinded.vout[0].nAsset.vchCommitment.assign(33, 0x00);
    blinded.vout[0].nAsset.vchCommitment[0] = 10;
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(blinded), registry, err));
}

/* ---------------------------------------------------------------------------
 * Enforcement: which spends a freeze can reach.
 * ------------------------------------------------------------------------ */

//! Build a transaction with one input spending `spk`, with the given witness
//! and scriptSig.
static CMutableTransaction SpendOf(const CScript& script_sig,
                                   const std::vector<std::vector<unsigned char>>& witness)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(uint256S("0x55"), 0));
    tx.vin[0].scriptSig = script_sig;
    tx.witness.vtxinwit.resize(1);
    tx.witness.vtxinwit[0].scriptWitness.stack = witness;
    return tx;
}

static const std::vector<unsigned char> SIG64(64, 0x01);
static const std::vector<unsigned char> PUBKEY33(33, 0x02);

//! Single-owner scripts are freezable. This is the permissive half, and every
//! entry here is a form in which somebody can hold a supervised asset outright.
BOOST_AUTO_TEST_CASE(single_owner_spends_are_freezable)
{
    const std::vector<unsigned char> hash20(20, 0x03), hash32(32, 0x04);

    // P2WPKH: <sig> <pubkey>.
    const CScript p2wpkh = CScript() << OP_0 << hash20;
    BOOST_CHECK(IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {SIG64, PUBKEY33})), 0, p2wpkh));

    // P2TR key path: one witness element, and one more if there is an annex.
    const CScript p2tr = CScript() << OP_1 << hash32;
    BOOST_CHECK(IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {SIG64})), 0, p2tr));
    const std::vector<unsigned char> annex{0x50, 0x00};
    BOOST_CHECK(IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {SIG64, annex})), 0, p2tr));

    // Legacy forms, unambiguous from the output alone.
    const CScript p2pkh = CScript() << OP_DUP << OP_HASH160 << hash20 << OP_EQUALVERIFY
                                    << OP_CHECKSIG;
    BOOST_CHECK(IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {})), 0, p2pkh));
    const CScript p2pk = CScript() << PUBKEY33 << OP_CHECKSIG;
    BOOST_CHECK(IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {})), 0, p2pk));

    // P2SH wrapping P2WPKH, which the spend reveals. Covered so that a
    // legacy-wrapped address is not an evasion route.
    CScript witness_program;
    witness_program << OP_0 << hash20;
    const CScript p2sh = CScript() << OP_HASH160 << hash20 << OP_EQUAL;
    const CScript redeem_push =
        CScript() << std::vector<unsigned char>(witness_program.begin(), witness_program.end());
    BOOST_CHECK(
        IsSingleOwnerSpend(CTransaction(SpendOf(redeem_push, {SIG64, PUBKEY33})), 0, p2sh));
}

//! THE RULE THAT KEEPS A FREEZE FROM TAKING HOSTAGES. Everything here is a
//! script somebody else may have a claim on, so freezing it would strand a
//! counterparty who did nothing, and freeze a contract whose timelocks keep
//! running. This is why supervised assets work on Lightning and on the DEX.
BOOST_AUTO_TEST_CASE(shared_scripts_are_never_freezable)
{
    const std::vector<unsigned char> hash20(20, 0x03), hash32(32, 0x04);

    // P2WSH: a Lightning funding output, an HTLC, a covenant.
    const CScript p2wsh = CScript() << OP_0 << hash32;
    BOOST_CHECK(!IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {SIG64, SIG64, {}})), 0,
                                    p2wsh));

    // P2TR SCRIPT path: the control block makes the witness longer than one.
    const CScript p2tr = CScript() << OP_1 << hash32;
    const std::vector<unsigned char> control(33, 0xc0);
    BOOST_CHECK(!IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {SIG64, SIG64, control})), 0,
                                    p2tr));

    // Bare multisig.
    const CScript multisig = CScript() << OP_2 << PUBKEY33 << PUBKEY33 << OP_2 << OP_CHECKMULTISIG;
    BOOST_CHECK(!IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {})), 0, multisig));

    // P2SH that does NOT wrap P2WPKH.
    const CScript p2sh = CScript() << OP_HASH160 << hash20 << OP_EQUAL;
    const CScript redeem_push = CScript() << std::vector<unsigned char>{OP_TRUE};
    BOOST_CHECK(!IsSingleOwnerSpend(CTransaction(SpendOf(redeem_push, {SIG64, PUBKEY33})), 0,
                                    p2sh));

    // A future witness version nobody has defined yet.
    const CScript unknown_version = CScript() << OP_2 << hash32;
    BOOST_CHECK(!IsSingleOwnerSpend(CTransaction(SpendOf(CScript(), {SIG64})), 0,
                                    unknown_version));

    // A supervision record itself, which is bare and consensus-gated.
    const CKey op = MakePrivKey(91);
    const auto record = SignRecord(SupervisionRecordKind::FREEZE, CAsset(uint256S("0xaa")),
                                   uint256S("0xbb"), XOnlyPubKey(), op, RECORD_INPUT);
    BOOST_CHECK(!IsSingleOwnerSpend(CTransaction(SpendOf(CScript() << SIG64, {})), 0,
                                    BuildSupervisionRecordScript(record)));

    // A witness the transaction does not carry at all.
    CMutableTransaction no_witness;
    no_witness.vin.emplace_back(COutPoint(uint256S("0x55"), 0));
    const CScript p2wpkh = CScript() << OP_0 << hash20;
    BOOST_CHECK(!IsSingleOwnerSpend(CTransaction(no_witness), 0, p2wpkh));
    // ...and an input index that does not exist.
    BOOST_CHECK(!IsSingleOwnerSpend(CTransaction(no_witness), 7, p2wpkh));
}

//! A freeze names a scriptPubKey by its hash, so the registry answer must
//! depend on the exact script and nothing else.
BOOST_AUTO_TEST_CASE(freeze_targets_are_script_hashes)
{
    const CScript a = CScript() << OP_0 << std::vector<unsigned char>(20, 0x03);
    const CScript b = CScript() << OP_0 << std::vector<unsigned char>(20, 0x04);
    BOOST_CHECK(SupervisionTargetHash(a) == SupervisionTargetHash(a));
    BOOST_CHECK(SupervisionTargetHash(a) != SupervisionTargetHash(b));
}

/* ---------------------------------------------------------------------------
 * Pause: a freeze naming every script at once.
 * ------------------------------------------------------------------------ */

//! Pause reuses the freeze machinery entirely, which is the point of expressing
//! it as a wildcard target rather than a new record type: signed admission, the
//! registry, unfreeze-as-spend, reorg handling and eviction all apply unchanged.
BOOST_AUTO_TEST_CASE(pause_is_a_freeze_on_every_script)
{
    SupervisionRegistry registry;
    const CKey op = MakePrivKey(101), rec = MakePrivKey(102);

    SupervisionDeclaration decl;
    decl.descriptor.operational_key = XOnlyPubKey(op.GetPubKey());
    decl.descriptor.recovery_key = XOnlyPubKey(rec.GetPubKey());
    decl.descriptor.feature_bits = SUPERVISION_FEATURE_PAUSE;
    uint256 entropy;
    GenerateSupervisedAssetEntropy(entropy, ISSUANCE_PREVOUT, CONTRACT_HASH, decl.descriptor);
    CalculateAsset(decl.asset, entropy);
    registry.AddAsset(decl);

    const uint256 alice = uint256S("0xa11ce"), bob = uint256S("0xb0b");
    BOOST_CHECK(!registry.IsFrozen(decl.asset, alice));
    BOOST_CHECK(!registry.IsPaused(decl.asset));
    BOOST_CHECK(registry.PauseAllowed(decl.asset));

    // One record, and everybody is frozen -- including holders nobody named.
    registry.AddFreeze(decl.asset, SUPERVISION_PAUSE_TARGET);
    BOOST_CHECK(registry.IsPaused(decl.asset));
    BOOST_CHECK(registry.IsFrozen(decl.asset, alice));
    BOOST_CHECK(registry.IsFrozen(decl.asset, bob));

    // Lifting it is spending that record, like any other freeze.
    registry.SubFreeze(decl.asset, SUPERVISION_PAUSE_TARGET);
    BOOST_CHECK(!registry.IsPaused(decl.asset));
    BOOST_CHECK(!registry.IsFrozen(decl.asset, alice));

    // A pause and a targeted freeze are independent: lifting the pause must not
    // lift a freeze aimed at somebody in particular.
    registry.AddFreeze(decl.asset, alice);
    registry.AddFreeze(decl.asset, SUPERVISION_PAUSE_TARGET);
    registry.SubFreeze(decl.asset, SUPERVISION_PAUSE_TARGET);
    BOOST_CHECK(registry.IsFrozen(decl.asset, alice));
    BOOST_CHECK(!registry.IsFrozen(decl.asset, bob));
}

//! Only an asset issued with the capability may be paused. Checked at admission
//! rather than at enforcement, because a record that should never have been
//! admitted must not reach the registry at all: by enforcement time the
//! wildcard has already answered "frozen" for every holder of the asset.
BOOST_AUTO_TEST_CASE(pause_needs_the_capability_it_was_issued_with)
{
    SupervisionRegistry registry;
    const CKey op = MakePrivKey(111), rec = MakePrivKey(112);
    std::string err;

    // An asset issued WITHOUT the bit.
    const SupervisionDeclaration plain = RegisterAsset(registry, op, rec);
    BOOST_CHECK(!registry.PauseAllowed(plain.asset));
    const auto refused = SignRecord(SupervisionRecordKind::FREEZE, plain.asset,
                                    SUPERVISION_PAUSE_TARGET, XOnlyPubKey(), op, RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(refused)), registry, err));
    // A targeted freeze on the same asset is fine, so it is the wildcard that
    // was refused and not the record.
    const auto targeted = SignRecord(SupervisionRecordKind::FREEZE, plain.asset,
                                     uint256S("0x1234"), XOnlyPubKey(), op, RECORD_INPUT);
    BOOST_CHECK_MESSAGE(CheckSupervisionRecords(CTransaction(RecordTx(targeted)), registry, err),
                        err);

    // An asset issued WITH the bit.
    SupervisionDeclaration allowed;
    allowed.descriptor.operational_key = XOnlyPubKey(op.GetPubKey());
    allowed.descriptor.recovery_key = XOnlyPubKey(rec.GetPubKey());
    allowed.descriptor.feature_bits = SUPERVISION_FEATURE_PAUSE;
    uint256 entropy;
    GenerateSupervisedAssetEntropy(entropy, COutPoint(uint256S("0x77"), 1), CONTRACT_HASH,
                                   allowed.descriptor);
    CalculateAsset(allowed.asset, entropy);
    registry.AddAsset(allowed);

    const auto ok = SignRecord(SupervisionRecordKind::FREEZE, allowed.asset,
                               SUPERVISION_PAUSE_TARGET, XOnlyPubKey(), op, RECORD_INPUT);
    BOOST_CHECK_MESSAGE(CheckSupervisionRecords(CTransaction(RecordTx(ok)), registry, err), err);

    // And a pause still needs the operational key like any other freeze.
    const auto forged = SignRecord(SupervisionRecordKind::FREEZE, allowed.asset,
                                   SUPERVISION_PAUSE_TARGET, XOnlyPubKey(), MakePrivKey(113),
                                   RECORD_INPUT);
    BOOST_CHECK(!CheckSupervisionRecords(CTransaction(RecordTx(forged)), registry, err));
}

//! The pause bit changes the asset id, like every other committed field. A
//! holder can therefore tell from the id alone whether what they are accepting
//! can be stopped wholesale.
BOOST_AUTO_TEST_CASE(the_pause_bit_changes_the_asset_id)
{
    SupervisionDescriptor plain = MakeDescriptor();
    SupervisionDescriptor pausable = MakeDescriptor();
    pausable.feature_bits = SUPERVISION_FEATURE_PAUSE;

    uint256 a, b;
    GenerateSupervisedAssetEntropy(a, ISSUANCE_PREVOUT, CONTRACT_HASH, plain);
    GenerateSupervisedAssetEntropy(b, ISSUANCE_PREVOUT, CONTRACT_HASH, pausable);
    BOOST_CHECK(a != b);
}

/* ---------------------------------------------------------------------------
 * Decoding: the ids a decoded transaction names (TxToUniv, core_write.cpp).
 *
 * Every RPC that prints a transaction -- decoderawtransaction,
 * getrawtransaction, getblock, gettransaction's decoded view, the REST
 * interface -- goes through TxToUniv, so an issuance printed with the ordinary
 * derivation names an asset that does not exist while the outputs carry the
 * real one.
 * ------------------------------------------------------------------------ */

static UniValue Decode(const CTransaction& tx, std::optional<int> block_height = std::nullopt)
{
    UniValue decoded(UniValue::VOBJ);
    TxToUniv(tx, uint256(), decoded, /*include_hex=*/false, /*serialize_flags=*/0, /*txundo=*/nullptr,
             TxVerbosity::SHOW_DETAILS, block_height);
    return decoded;
}

//! Restores the activation height a test case moves.
struct SupervisionHeightGuard {
    const int saved{g_supervision_height};
    ~SupervisionHeightGuard() { g_supervision_height = saved; }
};

static uint256 PlainEntropy(const COutPoint& prevout, const uint256& contract)
{
    uint256 entropy;
    GenerateAssetEntropy(entropy, prevout, contract);
    return entropy;
}

//! The decoded issuance names exactly what validation derives, and what the
//! issuance's own outputs carry.
BOOST_AUTO_TEST_CASE(decoded_supervised_issuance_names_the_asset_validation_derives)
{
    SupervisionHeightGuard guard;
    g_supervision_height = 1;

    SupervisionDeclaration decl;
    const SupervisionDescriptor desc = MakeDescriptor();
    const CTransaction tx(MakeSupervisedIssuance(desc, decl));

    uint256 validated;
    std::string err;
    BOOST_REQUIRE_MESSAGE(CheckSupervisedIssuance(tx, decl, validated, err), err);
    CAsset token;
    CalculateReissuanceToken(token, validated, /*fConfidential=*/false);

    // Unconfirmed (decoderawtransaction) and confirmed at an active height
    // (getrawtransaction, getblock) read it the same way.
    for (const std::optional<int>& height : {std::optional<int>{}, std::optional<int>{1}, std::optional<int>{500}}) {
        const UniValue decoded = Decode(tx, height);
        const UniValue& issuance = decoded["vin"][0]["issuance"];
        BOOST_CHECK_EQUAL(issuance["assetEntropy"].get_str(), validated.GetHex());
        BOOST_CHECK_EQUAL(issuance["asset"].get_str(), decl.asset.GetHex());
        BOOST_CHECK_EQUAL(issuance["token"].get_str(), token.GetHex());
        BOOST_CHECK(issuance["supervised"].isTrue());
        BOOST_CHECK(!issuance["isreissuance"].isTrue());
        // The outputs carry the asset and token the issuance block names.
        BOOST_CHECK_EQUAL(decoded["vout"][0]["asset"].get_str(), decl.asset.GetHex());
        BOOST_CHECK_EQUAL(decoded["vout"][1]["asset"].get_str(), token.GetHex());
    }
}

//! Below the activation height a declaration is inert and consensus derives
//! plainly, so a transaction confirmed there is decoded plainly too. A chain
//! that never schedules supervision derives plainly at every height.
BOOST_AUTO_TEST_CASE(decoded_issuance_follows_the_activation_height)
{
    SupervisionHeightGuard guard;
    SupervisionDeclaration decl;
    const CTransaction tx(MakeSupervisedIssuance(MakeDescriptor(), decl));
    const std::string plain = PlainEntropy(ISSUANCE_PREVOUT, CONTRACT_HASH).GetHex();

    g_supervision_height = 100;
    UniValue issuance = Decode(tx, 99)["vin"][0]["issuance"];
    BOOST_CHECK_EQUAL(issuance["assetEntropy"].get_str(), plain);
    BOOST_CHECK(!issuance.exists("supervised"));
    issuance = Decode(tx, 100)["vin"][0]["issuance"];
    BOOST_CHECK_EQUAL(issuance["asset"].get_str(), decl.asset.GetHex());
    BOOST_CHECK(issuance["supervised"].isTrue());
    // Unconfirmed on a chain that schedules the rule: a mempool admits the
    // declaration only once it is active, so it is read as it will confirm.
    issuance = Decode(tx)["vin"][0]["issuance"];
    BOOST_CHECK_EQUAL(issuance["asset"].get_str(), decl.asset.GetHex());

    g_supervision_height = 0;
    for (const std::optional<int>& height : {std::optional<int>{}, std::optional<int>{1000000}}) {
        issuance = Decode(tx, height)["vin"][0]["issuance"];
        BOOST_CHECK_EQUAL(issuance["assetEntropy"].get_str(), plain);
        BOOST_CHECK(!issuance.exists("supervised"));
    }
}

//! The "issuance" object an ordinary input has always been printed with. Built
//! here key by key from the plain derivation, so that comparing its serialization
//! pins the keys, their order, their values and their JSON types at once.
static std::string OrdinaryIssuanceJson(const CTxIn& txin)
{
    const CAssetIssuance& issuance = txin.assetIssuance;
    const bool reissuance = !issuance.assetBlindingNonce.IsNull();
    const uint256 entropy = reissuance ? issuance.assetEntropy : PlainEntropy(txin.prevout, issuance.assetEntropy);
    CAsset asset, token;
    CalculateAsset(asset, entropy);
    CalculateReissuanceToken(token, entropy, issuance.nAmount.IsCommitment());

    UniValue expected(UniValue::VOBJ);
    expected.pushKV("assetBlindingNonce", issuance.assetBlindingNonce.GetHex());
    expected.pushKV("assetEntropy", entropy.GetHex());
    expected.pushKV("isreissuance", reissuance);
    if (!reissuance) expected.pushKV("token", token.GetHex());
    expected.pushKV("asset", asset.GetHex());
    if (issuance.nAmount.IsExplicit()) {
        expected.pushKV("assetamount", ValueFromAmount(issuance.nAmount.GetAmount()));
    } else if (issuance.nAmount.IsCommitment()) {
        expected.pushKV("assetamountcommitment", HexStr(issuance.nAmount.vchCommitment));
    }
    expected.pushKV("denomination", static_cast<int>(issuance.nDenomination));
    if (issuance.nInflationKeys.IsExplicit()) {
        expected.pushKV("tokenamount", ValueFromAmount(issuance.nInflationKeys.GetAmount()));
    } else if (issuance.nInflationKeys.IsCommitment()) {
        expected.pushKV("tokenamountcommitment", HexStr(issuance.nInflationKeys.vchCommitment));
    }
    return expected.write();
}

//! An ordinary issuance or reissuance is decoded exactly as before, whether its
//! amounts are explicit, blinded, zero or absent.
BOOST_AUTO_TEST_CASE(decoded_ordinary_issuance_is_unchanged)
{
    SupervisionHeightGuard guard;

    const CConfidentialValue none;
    CConfidentialValue blinded_amount, blinded_tokens;
    blinded_amount.vchCommitment.assign(33, 0x08);
    blinded_tokens.vchCommitment.assign(33, 0x09);
    const std::vector<std::pair<CConfidentialValue, CConfidentialValue>> amounts{
        {CConfidentialValue(1000), CConfidentialValue(1)},
        {blinded_amount, blinded_tokens},
        {blinded_amount, CConfidentialValue(1)},
        {CConfidentialValue(1000), blinded_tokens},
        {blinded_amount, none},
        {none, blinded_tokens},
        {CConfidentialValue(1000), none},
        {none, CConfidentialValue(1)},
        {CConfidentialValue(0), CConfidentialValue(1)},
        {CConfidentialValue(1000), CConfidentialValue(0)},
    };

    for (const bool reissuance : {false, true}) {
        for (const auto& [amount, tokens] : amounts) {
            // A reissuance creates no reissuance tokens.
            if (reissuance && !tokens.IsNull()) continue;

            CMutableTransaction mtx;
            mtx.vin.emplace_back(ISSUANCE_PREVOUT);
            CAssetIssuance& issuance = mtx.vin[0].assetIssuance;
            if (reissuance) issuance.assetBlindingNonce = uint256::ONE;
            issuance.assetEntropy = CONTRACT_HASH;
            issuance.nDenomination = 2;
            issuance.nAmount = amount;
            issuance.nInflationKeys = tokens;

            const std::string expected = OrdinaryIssuanceJson(mtx.vin[0]);
            // With the rule off, on, and on but not yet reached by the block.
            for (const auto& [activation, height] : std::vector<std::pair<int, std::optional<int>>>{
                     {0, std::nullopt}, {1, std::nullopt}, {1, 1}, {100, 99}}) {
                g_supervision_height = activation;
                const UniValue decoded = Decode(CTransaction(mtx), height);
                BOOST_CHECK_EQUAL(decoded["vin"][0]["issuance"].write(), expected);
            }
        }
    }
}

//! A declaration is adopted only when it names the asset this issuance
//! derives, through the same parser validation uses. Anything else -- a
//! declaration of other terms, a malformed one -- leaves the ordinary
//! derivation standing, so an ordinary issuance is never mislabelled.
BOOST_AUTO_TEST_CASE(decoded_issuance_ignores_declarations_that_do_not_name_it)
{
    SupervisionHeightGuard guard;
    g_supervision_height = 1;
    const std::string plain = PlainEntropy(ISSUANCE_PREVOUT, CONTRACT_HASH).GetHex();

    SupervisionDeclaration decl;
    const SupervisionDescriptor desc = MakeDescriptor();
    const CMutableTransaction base = MakeSupervisedIssuance(desc, decl);

    // Other terms: the declaration names an asset this issuance does not create.
    SupervisionDescriptor other = desc;
    other.operational_key = MakeKey(3);
    uint256 other_entropy;
    GenerateSupervisedAssetEntropy(other_entropy, ISSUANCE_PREVOUT, CONTRACT_HASH, other);
    CAsset other_asset;
    CalculateAsset(other_asset, other_entropy);
    CMutableTransaction lies = base;
    lies.vout.back().scriptPubKey = BuildSupervisionScript(other_asset, desc);
    // Validation refuses it; the decoder must not adopt it either.
    uint256 unused;
    std::string err;
    BOOST_CHECK(!CheckSupervisedIssuance(CTransaction(lies), *ParseSupervisionScript(lies.vout.back().scriptPubKey), unused, err));
    UniValue issuance = Decode(CTransaction(lies))["vin"][0]["issuance"];
    BOOST_CHECK_EQUAL(issuance["assetEntropy"].get_str(), plain);
    BOOST_CHECK(!issuance.exists("supervised"));

    // Malformed: the marker is there but the descriptor is cut short, so it is
    // not a declaration at all, to validation or to the decoder.
    CMutableTransaction cut = base;
    cut.vout.back().scriptPubKey = CScript() << SUPERVISION_MARKER << OP_DROP
        << std::vector<unsigned char>(decl.asset.begin(), decl.asset.end()) << OP_DROP
        << std::vector<unsigned char>(SUPERVISION_DESCRIPTOR_SIZE - 1, 0x01) << OP_DROP << OP_RETURN;
    BOOST_CHECK(!ParseSupervisionScript(cut.vout.back().scriptPubKey).has_value());
    bool malformed = false;
    BOOST_CHECK(!SupervisionFromTx(CTransaction(cut), malformed).has_value());
    issuance = Decode(CTransaction(cut))["vin"][0]["issuance"];
    BOOST_CHECK_EQUAL(issuance["assetEntropy"].get_str(), plain);
    BOOST_CHECK(!issuance.exists("supervised"));

    // Two declarations: no node accepts the transaction, and it still decodes
    // without fault, by the declaration that names its issuance.
    CMutableTransaction twice = base;
    twice.vout.push_back(twice.vout.back());
    BOOST_CHECK(!SupervisionFromTx(CTransaction(twice), malformed).has_value());
    BOOST_CHECK(malformed);
    issuance = Decode(CTransaction(twice))["vin"][0]["issuance"];
    BOOST_CHECK_EQUAL(issuance["asset"].get_str(), decl.asset.GetHex());
}

//! With several issuance inputs, only the one the declaration names derives
//! supervised. A reissuance quotes the supervised entropy and decodes to the
//! supervised asset with no declaration to look for.
BOOST_AUTO_TEST_CASE(decoded_issuances_are_read_per_input)
{
    SupervisionHeightGuard guard;
    g_supervision_height = 1;

    SupervisionDeclaration decl;
    const SupervisionDescriptor desc = MakeDescriptor();
    CMutableTransaction mtx = MakeSupervisedIssuance(desc, decl);
    uint256 supervised;
    GenerateSupervisedAssetEntropy(supervised, ISSUANCE_PREVOUT, CONTRACT_HASH, desc);

    // Input 0: an ordinary new issuance from another outpoint.
    const COutPoint plain_prevout{uint256S("0x03"), 1};
    CTxIn plain_in{plain_prevout};
    plain_in.assetIssuance.assetEntropy = CONTRACT_HASH;
    plain_in.assetIssuance.nAmount = CConfidentialValue(5);
    plain_in.assetIssuance.nInflationKeys = CConfidentialValue(1);
    // Input 2: a reissuance of the supervised asset, its token held explicit.
    CTxIn reissue_in{COutPoint{uint256S("0x04"), 0}};
    reissue_in.assetIssuance.assetBlindingNonce = uint256::ONE;
    reissue_in.assetIssuance.assetEntropy = supervised;
    reissue_in.assetIssuance.nAmount = CConfidentialValue(7);
    mtx.vin.insert(mtx.vin.begin(), plain_in);
    mtx.vin.push_back(reissue_in);
    const CTransaction tx(mtx);

    const UniValue decoded = Decode(tx);
    const UniValue& first = decoded["vin"][0]["issuance"];
    const uint256 plain = PlainEntropy(plain_prevout, CONTRACT_HASH);
    CAsset plain_token, supervised_token;
    CalculateReissuanceToken(plain_token, plain, /*fConfidential=*/false);
    CalculateReissuanceToken(supervised_token, supervised, /*fConfidential=*/false);
    BOOST_CHECK_EQUAL(first["assetEntropy"].get_str(), plain.GetHex());
    BOOST_CHECK_EQUAL(first["token"].get_str(), plain_token.GetHex());
    BOOST_CHECK(!first.exists("supervised"));

    const UniValue& second = decoded["vin"][1]["issuance"];
    BOOST_CHECK_EQUAL(second["assetEntropy"].get_str(), supervised.GetHex());
    BOOST_CHECK_EQUAL(second["asset"].get_str(), decl.asset.GetHex());
    BOOST_CHECK_EQUAL(second["token"].get_str(), supervised_token.GetHex());
    BOOST_CHECK(second["supervised"].isTrue());

    const UniValue& reissuance = decoded["vin"][2]["issuance"];
    BOOST_CHECK(reissuance["isreissuance"].isTrue());
    BOOST_CHECK_EQUAL(reissuance["assetEntropy"].get_str(), supervised.GetHex());
    BOOST_CHECK_EQUAL(reissuance["asset"].get_str(), decl.asset.GetHex());
    BOOST_CHECK(!reissuance.exists("token"));
    BOOST_CHECK(!reissuance.exists("supervised"));
}

struct SupervisionScratchGuard {
    SupervisionRegistry registry;
    SupervisionRegistry* previous{SupervisionRegistry::t_scratch};
    SupervisionScratchGuard() { SupervisionRegistry::t_scratch = &registry; }
    ~SupervisionScratchGuard() { SupervisionRegistry::t_scratch = previous; }
};

BOOST_AUTO_TEST_CASE(rebuild_rotations_in_height_order_with_reused_key)
{
    SupervisionHeightGuard height_guard;
    g_supervision_height = 1;
    SupervisionScratchGuard scratch;
    const auto desc = MakeDescriptor();
    SupervisionDeclaration decl;
    MakeSupervisedIssuance(desc, decl);
    CCoinsViewDB db{"supervision-rebuild", 1 << 20, true, false};
    CCoinsViewCache view(&db);
    view.AddCoin(COutPoint(uint256S("04"), 0),
                 Coin(CTxOut(decl.asset, 0, BuildSupervisionScript(decl.asset, desc)), 1, false), false);
    const XOnlyPubKey a = desc.operational_key, b = MakeKey(3), c = MakeKey(4);
    const auto add_rotation = [&](const char* hash, unsigned int height, const XOnlyPubKey& old_key,
                                  const XOnlyPubKey& new_key) {
        SupervisionRecord record;
        record.asset = decl.asset;
        record.kind = SupervisionRecordKind::ROTATE_OPERATIONAL;
        record.old_key = old_key;
        record.signature.resize(64);
        record.SetNewKey(new_key);
        view.AddCoin(COutPoint(uint256S(hash), 0),
                     Coin(CTxOut(decl.asset, 0, BuildSupervisionRecordScript(record)), height, false), false);
    };
    add_rotation("02", 2, a, b);
    add_rotation("03", 3, b, a);
    add_rotation("01", 4, a, c);
    view.SetBestBlock(uint256S("05"));
    BOOST_REQUIRE(view.Flush());
    BOOST_REQUIRE(RebuildSupervisionRegistry(db));
    BOOST_REQUIRE(scratch.registry.OperationalKey(decl.asset));
    BOOST_CHECK(*scratch.registry.OperationalKey(decl.asset) == c);
    BOOST_REQUIRE(RebuildSupervisionRegistry(db));
    BOOST_CHECK(*scratch.registry.OperationalKey(decl.asset) == c);
}

BOOST_AUTO_TEST_CASE(declaration_sweep_rechecks_explicit_outputs)
{
    SupervisionScratchGuard scratch;
    SupervisionDeclaration decl;
    CMutableTransaction issuance = MakeSupervisedIssuance(MakeDescriptor(), decl);
    CBlock block;
    BOOST_CHECK(!BlockHasSupervisionUpdates(block));
    block.vtx.push_back(MakeTransactionRef(issuance));
    BOOST_CHECK(BlockHasSupervisionUpdates(block));

    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint prevout(uint256S("10"), 0);
    view.AddCoin(prevout, Coin(CTxOut(decl.asset, 10, CScript() << OP_TRUE), 1, false), false);
    CMutableTransaction spend;
    spend.vin.emplace_back(prevout);
    spend.vout.emplace_back(decl.asset, 10, CScript() << OP_TRUE);
    BOOST_CHECK(!SupervisionInvalidates(CTransaction(spend), view, scratch.registry));
    scratch.registry.AddAsset(decl);
    BOOST_CHECK(!SupervisionInvalidates(CTransaction(spend), view, scratch.registry));
    spend.vout[0].nValue.vchCommitment.assign(33, 0);
    spend.vout[0].nValue.vchCommitment[0] = 8;
    BOOST_CHECK(SupervisionInvalidates(CTransaction(spend), view, scratch.registry));

    // Before registration the same outputs do not trigger supervision policy.
    SupervisionRegistry empty;
    BOOST_CHECK(!SupervisionInvalidates(CTransaction(spend), view, empty));

    auto& pool = *m_node.mempool;
    LOCK(pool.cs);
    const auto tx = MakeTransactionRef(spend);
    pool.addUnchecked(TestMemPoolEntryHelper().FromTx(tx));
    pool.removeStaleSupervision(view);
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    spend.vout[0].nValue = CConfidentialValue(10);
    spend.vout[0].nAsset.vchCommitment.assign(33, 0);
    spend.vout[0].nAsset.vchCommitment[0] = 10;
    BOOST_CHECK(SupervisionInvalidates(CTransaction(spend), view, scratch.registry));
}

BOOST_AUTO_TEST_SUITE_END()
