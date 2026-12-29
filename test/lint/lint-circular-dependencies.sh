#!/usr/bin/env bash
#
# Copyright (c) 2018-2021 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# Check for circular dependencies

export LC_ALL=C

EXPECTED_CIRCULAR_DEPENDENCIES=(
    "chainparamsbase -> util/system -> chainparamsbase"
    "node/blockstorage -> validation -> node/blockstorage"
    "index/blockfilterindex -> node/blockstorage -> validation -> index/blockfilterindex"
    "index/base -> validation -> index/blockfilterindex -> index/base"
    "index/coinstatsindex -> node/coinstats -> index/coinstatsindex"
    "policy/fees -> txmempool -> policy/fees"
    "qt/addresstablemodel -> qt/walletmodel -> qt/addresstablemodel"
    "qt/recentrequeststablemodel -> qt/walletmodel -> qt/recentrequeststablemodel"
    "qt/sendcoinsdialog -> qt/walletmodel -> qt/sendcoinsdialog"
    "qt/transactiontablemodel -> qt/walletmodel -> qt/transactiontablemodel"
    "wallet/fees -> wallet/wallet -> wallet/fees"
    "wallet/wallet -> wallet/walletdb -> wallet/wallet"
    "node/coinstats -> validation -> node/coinstats"
    # ELEMENTs: introduced by https://github.com/ElementsProject/elements/pull/1270
    "chain -> validation -> chain"
    "chain -> validation -> consensus/tx_verify -> chain"
    "dynafed -> validation -> dynafed"
    "pegins -> validation -> pegins"
    "chain -> node/context -> txmempool -> chain"
    "chain -> validation -> deploymentstatus -> chain"
    "chain -> validation -> index/blockfilterindex -> chain"
    "chain -> validation -> primitives/pak -> chain"
    "chain -> validation -> txdb -> chain"
    "chain -> validation -> validationinterface -> chain"
    "chain -> validation -> txdb -> pow -> chain"
    "chain -> validation -> deploymentstatus -> versionbits -> chain"
    "confidential_validation -> pegins -> validation -> confidential_validation"
    "consensus/tx_verify -> pegins -> validation -> consensus/tx_verify"
    "dynafed -> validation -> primitives/pak -> dynafed"
    "pegins -> validation -> txmempool -> pegins"
    "block_proof -> chain -> validation -> block_proof"
    "block_proof -> chain -> validation -> txdb -> block_proof"
    "chain -> node/context -> net_processing -> node/blockstorage -> chain"
    "consensus/tx_verify -> pegins -> validation -> txmempool -> consensus/tx_verify"
    "block_proof -> chain -> node/context -> net_processing -> node/blockstorage -> block_proof"
    "core_io -> script/sign -> pegins -> validation -> signet -> core_io"
    # ELEMENTS: will be fixed by blinding cleanup
    "blindpsbt -> psbt -> blindpsbt"
    # ELEMENTS: not so easy to fix, caused by us doing asset ID lookups in the
    # wallet, from coin selection, to decide whether we are looking at a
    # multi-asset transaction or not. Probably this check should be done in
    # CreateTransaction instead.
    "wallet/coinselection -> wallet/wallet -> wallet/coinselection"
    # ELEMENTS: This enables convenience functions for dealing with fees
    # being denominated in different assets when g_con_any_asset_fees is
    # enabled  
    "exchangerates -> policy/policy -> policy/feerate -> exchangerates"
    # SEQUENTIA: the Bitcoin anchor and the proof-of-stake round machinery are
    # consensus state, so validation/chainparams read them and they read back.
    "anchor -> validation -> anchor"
    "anchor -> chainparams -> anchor"
    "policy/policy -> pos -> policy/policy"
    "chain -> validation -> pos -> chain"
    "chainparams -> pos -> script/standard -> chainparams"
    "anchor -> chain -> node/context -> net_processing -> node/blockstorage -> anchor"
    # SEQUENTIA: the block producer lives in NodeContext, which every one of
    # these already reaches through chain.
    "anchor -> chain -> node/context -> pos_producer -> anchor"
    "block_proof -> chain -> node/context -> pos_producer -> block_proof"
    # SEQUENTIA: the per-tip offer in net_processing makes block assembly's
    # selection (node/miner), which NodeContext reaches the same way.
    "chain -> node/context -> net_processing -> node/miner -> chain"
    "dynafed -> node/context -> net_processing -> node/miner -> dynafed"
    "anchor -> chain -> node/context -> net_processing -> node/miner -> anchor"
    "chain -> node/context -> net_processing -> node/miner -> pegins -> chain"
    "dynafed -> node/context -> net_processing -> node/miner -> pegins -> dynafed"
    "block_proof -> chain -> node/context -> net_processing -> node/miner -> pegins -> block_proof"
    # SEQUENTIA: certificate services and finality state share the chain index,
    # validation, the block producer, and network processing.
    "net_processing -> pos_cert_service -> net_processing"
    "pos_cert_service -> pos_producer -> pos_cert_service"
    "pos_cert_service -> validation -> pos_cert_service"
    "pos_finality_forkchoice -> validation -> pos_finality_forkchoice"
    "pos_auto_checkpoint -> pos_finality_forkchoice -> pos_auto_checkpoint"
    "pos_auto_checkpoint -> validation -> pos_auto_checkpoint"
    "pos_signing_record -> validation -> pos_signing_record"
    "anchor -> validation -> pos_finality_consensus -> anchor"
    "chain -> validation -> pos_finality_consensus -> chain"
    "chain -> validation -> pos_finality_store -> chain"
    "pos_finality_consensus -> pos_round_nominate -> pos_signing_record -> pos_finality_consensus"
    "chain -> node/context -> net_processing -> pos_cert_service -> chain"
    "pos_finality_consensus -> pos_round_nominate -> pos_signing_record -> validation -> pos_finality_consensus"
    "block_proof -> chain -> node/context -> pos_producer -> pos_round_nominate -> block_proof"
    "chain -> node/context -> net_processing -> pos_auto_checkpoint -> chain"
    "anchor -> chain -> node/context -> net_processing -> pos_auto_checkpoint -> anchor"
    "anchor -> chain -> node/context -> net_processing -> pos_auto_checkpoint -> pos_finality_forkchoice -> anchor"
    "chain -> node/context -> net_processing -> pos_auto_checkpoint -> pos_finality_forkchoice -> pos_finality_engine -> chain"
    "anchor -> chain -> node/context -> net_processing -> pos_auto_checkpoint -> pos_finality_forkchoice -> pos_finality_engine -> anchor"
)

EXIT_CODE=0

CIRCULAR_DEPENDENCIES=()

IFS=$'\n'
for CIRC in $(cd src && ../contrib/devtools/circular-dependencies.py {*,*/*,*/*/*}.{h,cpp} | sed -e 's/^Circular dependency: //'); do
    CIRCULAR_DEPENDENCIES+=( "$CIRC" )
    IS_EXPECTED_CIRC=0
    for EXPECTED_CIRC in "${EXPECTED_CIRCULAR_DEPENDENCIES[@]}"; do
        if [[ "${CIRC}" == "${EXPECTED_CIRC}" ]]; then
            IS_EXPECTED_CIRC=1
            break
        fi
    done
    if [[ ${IS_EXPECTED_CIRC} == 0 ]]; then
        echo "A new circular dependency in the form of \"${CIRC}\" appears to have been introduced."
        echo
        EXIT_CODE=1
    fi
done

for EXPECTED_CIRC in "${EXPECTED_CIRCULAR_DEPENDENCIES[@]}"; do
    IS_PRESENT_EXPECTED_CIRC=0
    for CIRC in "${CIRCULAR_DEPENDENCIES[@]}"; do
        if [[ "${CIRC}" == "${EXPECTED_CIRC}" ]]; then
            IS_PRESENT_EXPECTED_CIRC=1
            break
        fi
    done
    if [[ ${IS_PRESENT_EXPECTED_CIRC} == 0 ]]; then
        echo "Good job! The circular dependency \"${EXPECTED_CIRC}\" is no longer present."
        echo "Please remove it from EXPECTED_CIRCULAR_DEPENDENCIES in $0"
        echo "to make sure this circular dependency is not accidentally reintroduced."
        echo
        EXIT_CODE=1
    fi
done

exit ${EXIT_CODE}
