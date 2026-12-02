// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key_io.h>
#include <rpc/util.h>
#include <script/standard.h>
#include <supervision.h>
#include <util/strencodings.h>
#include <wallet/rpc/util.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>

/* SEQUENTIA: the one wallet-side operation supervised assets need (src/supervision.h).
 *
 * Everything else about supervision is in src/rpc/supervision.cpp, where nothing
 * signs: the node says what to sign, the key signs wherever it lives, and the node
 * assembles the result. That separation is the point, and this RPC does not weaken
 * it -- it signs only with a key the wallet ALREADY holds, and it can produce
 * nothing for a key it does not. An issuer whose authority lives in an HSM or
 * behind FROST never comes here; their sighash goes out to the signer and the
 * signature comes back, exactly as before.
 *
 * It exists because the wallet can also be the place the keys were made: the Assets
 * page offers to derive both supervision keys from the wallet at issuance, for an
 * issuer who has no signing setup of their own. For them the freeze flow would
 * otherwise be blocked on a signature the wallet was perfectly able to make but had
 * no way to be asked for -- BIP340 over a bare 32-byte message is not something any
 * existing wallet RPC does (signmessage is ECDSA over a prefixed, hashed string).
 *
 * It never signs bytes it is handed: it takes the operation's fields, computes the
 * tagged supervision hash itself, and signs only with the key the chain names for
 * that asset and role.
 */

namespace wallet {

//! The private key behind an x-only public key, from whichever ScriptPubKeyMan
//! holds it. Twin of GetStakerKey in rpc/spend.cpp, and for the same reason: the
//! generic signing path is driven by scripts, and this key is being asked to sign
//! something that is not a script at all. The wallet must be unlocked.
//!
//! x-only means the parity is not in the key, so both candidates are tried; the
//! resulting signature verifies under the x-only key either way, because BIP340
//! signing negates an odd-Y secret for us.
static bool GetSupervisionKey(const CWallet& wallet, const XOnlyPubKey& xonly, CKey& key_out)
{
    for (const bool odd : {false, true}) {
        std::vector<unsigned char> compressed{static_cast<unsigned char>(odd ? 0x03 : 0x02)};
        compressed.insert(compressed.end(), xonly.begin(), xonly.end());
        const CPubKey pubkey(compressed);
        if (!pubkey.IsFullyValid()) continue;
        for (ScriptPubKeyMan* spk_man : wallet.GetAllScriptPubKeyMans()) {
            if (auto* legacy = dynamic_cast<LegacyScriptPubKeyMan*>(spk_man)) {
                if (legacy->GetKey(pubkey.GetID(), key_out)) return true;
            } else if (auto* desc = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
                if (desc->GetStakingKey(pubkey, key_out)) return true;
            }
        }
    }
    return false;
}

RPCHelpMan signsupervisionhash()
{
    return RPCHelpMan{"signsupervisionhash",
        "\nSign a supervision operation with the key the chain names for it, if this wallet holds that key.\n"
        "\nTakes the operation's fields, the same ones getsupervisionrecordhash or getsupervisionunfreezehash\n"
        "takes, computes the message itself and signs it with BIP340 Schnorr. It never signs a message it\n"
        "is handed, and it signs only with the asset's CURRENT operational key (freeze, pause, unfreeze) or\n"
        "recovery key (rotation).\n"
        "\nThis is for the issuer whose supervision keys were derived from this wallet at issuance. An\n"
        "issuer whose keys live in an HSM, or behind a FROST quorum, signs the message there instead and\n"
        "never calls this: no supervision RPC has ever needed a private key, and none takes one.\n",
        {
            {"kind", RPCArg::Type::STR, RPCArg::Optional::NO, "freeze, pause, rotateoperational, rotaterecovery, or unfreeze."},
            {"asset", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The supervised asset."},
            {"target", RPCArg::Type::STR, RPCArg::Optional::NO, "For freeze: the address or scriptPubKey. For a rotation: the new x-only key. For unfreeze: the record's target hash. Ignored for pause."},
            {"oldkey", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Rotations only: the x-only key being replaced, which must be the current one."},
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "txid of the first input the record's transaction will spend; for unfreeze, of the freeze record."},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "vout of that outpoint."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "signature", "The 64-byte BIP340 signature."},
            {RPCResult::Type::STR_HEX, "sighash", "The 32-byte message this wallet computed and signed."},
            {RPCResult::Type::STR_HEX, "key", "The x-only key that signed."},
        }},
        RPCExamples{
            HelpExampleCli("signsupervisionhash", "\"freeze\" \"<asset>\" \"<address>\" null \"<txid>\" 0")
          + HelpExampleRpc("signsupervisionhash", "\"freeze\", \"<asset>\", \"<address>\", null, \"<txid>\", 0")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
    {
        std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
        if (!wallet) return NullUniValue;
        if (g_supervision_height <= 0) {
            throw JSONRPCError(RPC_MISC_ERROR, "supervised assets are not scheduled on this chain (supervised_assets_height is 0)");
        }

        const std::string kind = request.params[0].get_str();
        const COutPoint outpoint(ParseHashV(request.params[4], "txid"), request.params[5].get_int());
        const SupervisionRegistry& registry = SupervisionRegistry::GetInstance();

        uint256 sighash;
        CAsset asset;
        bool rotation_of_recovery{false}, rotation{false};
        if (kind == "unfreeze") {
            const std::string asset_hex = request.params[1].get_str();
            if (!IsHex(asset_hex) || asset_hex.size() != 64) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "asset must be 32 bytes of hex");
            }
            asset = CAsset(uint256S(asset_hex));
            const uint256 target = ParseHashV(request.params[2], "target");
            // Only a real freeze record of this asset and target can be released.
            std::map<COutPoint, Coin> coins;
            coins[outpoint];
            wallet->chain().findCoins(coins);
            const Coin& coin = coins.at(outpoint);
            const auto record = coin.IsSpent() ? std::nullopt : ParseSupervisionRecordScript(coin.out.scriptPubKey);
            if (!record || record->kind != SupervisionRecordKind::FREEZE || record->asset != asset || record->target != target) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "that outpoint is not an unspent freeze record of this asset and target");
            }
            sighash = SupervisionUnfreezeSigHash(outpoint, asset, target);
        } else {
            const bool rotating = kind == "rotateoperational" || kind == "rotaterecovery";
            const std::string target = kind == "pause" ? std::string() : request.params[2].get_str();
            const std::string old_key = rotating ? request.params[3].get_str() : std::string();
            SupervisionRecord record;
            std::string error;
            bool bad_address{false};
            const SupervisionAddressDecoder decode = [](const std::string& address, CScript& script) {
                const CTxDestination dest = DecodeDestination(address);
                if (!IsValidDestination(dest)) return false;
                script = GetScriptForDestination(dest);
                return true;
            };
            if (!SupervisionRecordFromFields(kind, request.params[1].get_str(), target, old_key, decode, record, error, bad_address)) {
                throw JSONRPCError(bad_address ? RPC_INVALID_ADDRESS_OR_KEY : RPC_INVALID_PARAMETER, error);
            }
            asset = record.asset;
            rotation = record.IsRotation();
            rotation_of_recovery = record.kind == SupervisionRecordKind::ROTATE_RECOVERY;
            if (rotation) {
                const auto current = rotation_of_recovery ? registry.RecoveryKey(asset) : registry.OperationalKey(asset);
                if (current && !(*current == record.old_key)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "oldkey is not the key this rotation replaces");
                }
            }
            sighash = SupervisionRecordSigHash(record, outpoint);
        }

        // The key is the chain's answer for this asset and role, never the
        // caller's: an x-only key of this wallet that is not this asset's
        // supervision key signs nothing here.
        const auto authority = rotation ? registry.RecoveryKey(asset) : registry.OperationalKey(asset);
        if (!authority) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "this chain knows no supervised asset with that id");
        }

        LOCK(wallet->cs_wallet);
        EnsureWalletIsUnlocked(*wallet);

        CKey key;
        if (!GetSupervisionKey(*wallet, *authority, key)) {
            throw JSONRPCError(RPC_WALLET_ERROR, strprintf(
                "this wallet does not hold the asset's current %s key; sign the message wherever that key lives "
                "and pass the signature to buildsupervisionrecord", rotation ? "recovery" : "operational"));
        }

        std::vector<unsigned char> sig(64);
        if (!key.SignSchnorr(sighash, sig, /*merkle_root=*/nullptr, /*aux=*/uint256())) {
            throw JSONRPCError(RPC_WALLET_ERROR, "signing failed");
        }

        UniValue result(UniValue::VOBJ);
        result.pushKV("signature", HexStr(sig));
        // HexStr, not GetHex: the order the supervision RPCs hand a message out in.
        result.pushKV("sighash", HexStr(sighash));
        result.pushKV("key", HexStr(*authority));
        return result;
    }};
}

} // namespace wallet
