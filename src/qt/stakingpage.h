// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_STAKINGPAGE_H
#define BITCOIN_QT_STAKINGPAGE_H

#include <QPointer>
#include <QWidget>

#include <qt/idlestake.h>
#include <qt/stakingstep.h>
#include <qt/walletmodel.h>

#include <univalue.h>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

class CollapsibleSection;
class WalletModel;
namespace interfaces {
class Node;
} // namespace interfaces
class PlatformStyle;

QT_BEGIN_NAMESPACE
class QCheckBox;
class QComboBox;
class QTableWidget;
class QLineEdit;
class QLabel;
class QPushButton;
class QShowEvent;
class QPaintEvent;
QT_END_NAMESPACE

/** A thin horizontal bar filled to `share` (0..1): this node's slice of the
 *  network's total stake. Painted rather than styled because QProgressBar
 *  cannot show a fraction of a percent, which is the interesting case here. */
class StakeShareBar : public QWidget
{
    Q_OBJECT
public:
    explicit StakeShareBar(QWidget* parent = nullptr);
    void setShare(double share);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    double m_share{0.0};
};

/** One tick per recent block, highlighted where this node produced it: the
 *  shape of "how often do I actually produce" at a glance. */
class BlockStripe : public QWidget
{
    Q_OBJECT
public:
    explicit BlockStripe(QWidget* parent = nullptr);
    //! `mine[i] == true` marks the i-th block (oldest first) as produced here.
    void setBlocks(const std::vector<bool>& mine);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    std::vector<bool> m_mine;
};

/**
 * Sequentia "Staking" page: one-click staking. Locks SEQ into a staking output
 * (via the registerstake wallet RPC) and shows the committee/registry status and
 * how to enable block production. All actions go through the node RPCs.
 */
class StakingPage : public QWidget
{
    Q_OBJECT

public:
    explicit StakingPage(const PlatformStyle* platformStyle, QWidget* parent = nullptr);
    void setModel(WalletModel* model);

private:
    void refreshRewards();
    void refreshSwaps();

    QTableWidget* m_rewards_table{nullptr};
    QCheckBox* m_ac_enabled{nullptr};
    QWidget* m_ac_form{nullptr};
    QComboBox* m_ac_target{nullptr};
    QLineEdit* m_ac_min{nullptr};
    QComboBox* m_ac_slippage{nullptr};
    QPushButton* m_ac_save{nullptr};
    QLabel* m_ac_status{nullptr};

    //! Cross-chain conversions with something of the staker's locked in them.
    //! Only a conversion into Bitcoin has a middle like this; a same-chain one
    //! is a single transaction and needs no watching.
    QWidget* m_swaps_box{nullptr};
    QLabel* m_swaps_intro{nullptr};
    QTableWidget* m_swaps_table{nullptr};
    QPushButton* m_swaps_resume{nullptr};

public:

public Q_SLOTS:
    void refresh();

private Q_SLOTS:
    //! Reward auto-conversion: the standing instruction, and what it would do.
    void onRewardConvertToggled(bool on);
    void onRewardConvertSave();
    void onResumeSwaps();

protected:
    void showEvent(QShowEvent* event) override;

private Q_SLOTS:
    void onStake();
    void onUnstake();
    //! Put the largest usable amount into the respective Amount field.
    void onStakeMax();
    void onUnstakeMax();
    //! Re-send the pending withdrawal with a higher network fee.
    void onUnstakeBump();
    //! Two-step unbonding: send every matured unbonding output to this wallet.
    void onClaimUnbonded();
    void onEnableProduction();
    void onRefreshClicked();
    //! Lend this wallet's stake weight to the signer named in the field, or
    //! take it back. Neither moves the staked coins.
    void onDelegate();
    void onUndelegate();
    //! Split pools: collect this wallet's share of what the pool has earned.
    void onCollectPoolRewards();
    //! Operator side: commit on-chain to how this node's blocks pay out.
    //! Running a pool is a node operation and lives only here.
    void onAnnouncePayout();
    void onPayoutPresetChanged();

private:
    //! Guarded: the wallet model is deleted at shutdown (and when the wallet is
    //! closed) while this page can still receive a timer or a posted reading.
    QPointer<WalletModel> m_wallet_model;
    const PlatformStyle* m_platform_style;

    QLabel* m_producer_status{nullptr};
    QLabel* m_intro{nullptr};
    //! The page introduction, with the unbonding period once it is known.
    void setIntro();
    //! A share of the network stake as a percentage, the same way everywhere.
    static QString FormatSharePct(double share);
    QPushButton* m_enable_button{nullptr};

    // The foldable cards this page updates a one-line summary for while closed.
    // Each is owned by its own group box; these are borrowed pointers.
    CollapsibleSection* m_production_section{nullptr};
    CollapsibleSection* m_pool_section{nullptr};
    CollapsibleSection* m_registry_section{nullptr};
    CollapsibleSection* m_blocks_section{nullptr};

    QLabel* m_summary{nullptr};
    QTableWidget* m_stakers{nullptr};
    QPushButton* m_refresh_button{nullptr};
    QLineEdit* m_stake_amount{nullptr};
    QPushButton* m_stake_max{nullptr};    //!< fill Amount with everything stakeable (balance minus fee headroom)
    QPushButton* m_stake_button{nullptr};
    QLabel* m_result{nullptr};
    QLabel* m_status{nullptr};

    // --- "Withdraw stake" (unstake) card ---
    QLabel* m_unstake_info{nullptr};      //!< what is withdrawable now / still unbonding
    QLineEdit* m_unstake_amount{nullptr};
    QPushButton* m_unstake_max{nullptr};  //!< fill Amount with everything withdrawable
    QPushButton* m_unstake_button{nullptr};
    //! Shown only while a withdrawal is waiting to confirm: re-sends it with a
    //! higher fee. The wallet's own RBF cannot touch these transactions.
    QPushButton* m_unstake_bump{nullptr};
    //! Enabled wrapper around the Withdraw button: carries the tooltip that says
    //! why the button is greyed out (a disabled widget gets no tooltip events).
    QWidget* m_unstake_button_holder{nullptr};
    QLabel* m_unstake_result{nullptr};
    //! Two-step unbonding (from the chain's activation height): a withdrawal
    //! parks the coins in an unbonding output, claimable only after the parent
    //! chain has advanced m_unbond_depth blocks. The row below says what is
    //! waiting and when; Claim moves what has matured to this wallet.
    QLabel* m_unbond_info{nullptr};
    QPushButton* m_claim_button{nullptr};
    QWidget* m_unbond_row{nullptr};
    QLabel* m_unbond_label{nullptr};
    bool m_two_step{false};
    int m_unbond_depth{0};
    bool m_unbond_parent_blocks{true};    //!< the depth counts Bitcoin blocks (else Sequentia blocks)
    int m_unstake_seen_tip{-1};           //!< tip the Withdraw card was last refreshed for

    // --- "Staking pool" card: delegate to a pool, or watch the one you are in ---
    //! The delegator's watch. A pool must announce a payout-policy change a
    //! notice period before it binds -- which only protects a delegator who
    //! SEES the notice, so anything pending is shouted here rather than filed
    //! in a table.
    QLabel* m_deleg_alerts{nullptr};
    QLabel* m_deleg_status{nullptr};
    QLineEdit* m_deleg_amount{nullptr};
    QLineEdit* m_deleg_signer{nullptr};
    QPushButton* m_deleg_button{nullptr};
    QPushButton* m_undeleg_button{nullptr};
    QPushButton* m_collect_button{nullptr};
    QLabel* m_deleg_result{nullptr};

    // --- "Run a staking pool" card: the OPERATOR console ---
    //! Deliberately node-only. Announcing a payout policy binds every block this
    //! key produces, needs the signer's own key, and is audited by strangers, so
    //! it belongs with the machine that produces the blocks rather than in a
    //! phone or browser wallet that cannot even be online when a block is due.
    QLabel* m_pool_status{nullptr};
    QLabel* m_pool_commitment{nullptr};
    //! Common payout policies, so an operator picks a shape rather than
    //! inventing a commission from nothing. "Custom" reveals the raw fields.
    QComboBox* m_payout_preset{nullptr};
    QLabel* m_payout_preset_note{nullptr};
    //! Truly custom: the exact scriptPubKey every coinbase must pay, and the
    //! height it binds from. Nothing else in the card can express these.
    QLineEdit* m_payout_script{nullptr};
    QLabel* m_payout_script_label{nullptr};
    QLineEdit* m_payout_activation{nullptr};
    QLabel* m_payout_activation_label{nullptr};
    //! Which of this wallet's staker keys the policy binds. Only shown when the
    //! wallet stakes with more than one: announcing is per-key, and with several
    //! the RPC cannot guess, so without this the card would be a dead end for
    //! exactly the operator who keeps a vesting-locked tranche and a small
    //! freely-spendable stake side by side.
    QComboBox* m_payout_signer{nullptr};
    QLabel* m_payout_signer_label{nullptr};
    QLineEdit* m_payout_commission{nullptr};
    QLineEdit* m_payout_address{nullptr};
    QLabel* m_payout_commission_label{nullptr};
    QLabel* m_payout_address_label{nullptr};
    QPushButton* m_payout_button{nullptr};
    QLabel* m_payout_result{nullptr};

    // --- "Your stake" card ---
    QLabel* m_my_stake{nullptr};
    QLabel* m_my_share{nullptr};
    StakeShareBar* m_share_bar{nullptr};
    QLabel* m_next_slot{nullptr};
    // --- "Block production" card ---
    QLabel* m_produced_count{nullptr};
    BlockStripe* m_stripe{nullptr};
    QLabel* m_produced_fees{nullptr};
    QLabel* m_last_produced{nullptr};
    // --- watch-only key ---
    QLineEdit* m_xpub{nullptr};
    QPushButton* m_xpub_copy{nullptr};
    QLabel* m_xpub_hint{nullptr};
    // --- blocks produced by this node ---
    QLabel* m_blocks_summary{nullptr};
    QTableWidget* m_blocks{nullptr};

    //! Public keys of the stakes this wallet controls, for "is this block ours".
    std::set<std::string> m_my_pubkeys;
    //! Stake weight the REGISTRY credits to this wallet's keys (atoms). Can be
    //! non-zero while the wallet holds no withdrawable staking output — config
    //! declared stake (-staker / genesis) has no UTXO at all, and an output
    //! funded by another wallet is not in this one's history. The Withdraw card
    //! needs it to explain that gap instead of claiming nothing is staked.
    uint64_t m_registry_stake{0};
    //! Cache of the costly per-staker ownership check (3 RPCs each): pubkey ->
    //! does this wallet control it. Membership never changes for a given key, so
    //! we only pay the derivation the first time we see a registered pubkey.
    std::map<std::string, bool> m_ismine_cache;

    //! Refresh the cards fed by getposslot / getposrecentblocks. Split out of
    //! refresh() because they read the chain rather than the wallet.
    void refreshOwnStake(const UniValue& registry);
    void refreshProducedBlocks();
    void refreshWatchOnlyKey();
    //! Refresh the "Withdraw stake" card from liststakeutxos: how much is
    //! withdrawable right now, how much is still unbonding and until when.
    //! Pass an already-fetched list to render exactly those numbers, so an
    //! action and the summary above it can never quote two different totals.
    void refreshUnstakeInfo(const UniValue* prefetched = nullptr);
    //! Refresh the unbonding row from listunbonding, and m_two_step with it.
    void refreshUnbonding();
    //! "about 2 weeks" for `count` blocks of the unit the unbonding depth uses.
    QString approxUnbondWait(int64_t count) const;
    //! Refresh the "Staking pool" card: where this wallet's weight is signing,
    //! what that pool has committed to, what it has announced but not yet bound
    //! (listdelegations), and the board of pools to choose from (listpools).
    void refreshDelegation();
    //! Refresh the "Run a staking pool" card: what this node's signer commands,
    //! who lent it, how reliably it produces, and what it has committed to.
    void refreshPoolOperator();
    //! The policy the card is about to announce, read from the chosen entry:
    //! "split", "lottery" or "direct" (custom commits a direct raw script).
    QString payoutModeName() const;
    int64_t payoutCommissionBp() const;

    //! Run an RPC (wallet=true uses the /wallet/<name> endpoint; false the node endpoint).
    //! `error_object`, when given, receives the error the node returned, whole.
    UniValue callRpc(const std::string& method, const UniValue& params, bool& ok, QString& error, bool wallet = true,
                     UniValue* error_object = nullptr);
    std::string walletUri() const;
    void setStatus(const QString& msg, bool error = false);
    //! Report the outcome of a card's action IN that card, next to the button
    //! that caused it. The page-wide status line sits below every card, off the
    //! bottom of a scrolled page, so a refusal shown only there reads as "the
    //! button does nothing".
    void setCardResult(QLabel* result, const QString& msg, bool error);
    //! Enable autonomous block production at runtime for the given staker public
    //! keys, through the wallet (startstaking): the wallet hands its own keys to
    //! the node's producer in-process, so this works for descriptor and legacy
    //! wallets alike and nothing is exported. An empty list means every key this
    //! wallet registered a stake for. No restart. Returns true if the node is now
    //! producing; `keys` receives how many keys the producer holds.
    bool enableProduction(const QStringList& pubkeys, QString& err, int* keys = nullptr);
    //! The registered staker public keys this wallet controls.
    QStringList walletStakerPubkeys();

    // --- Every action that sends: built once, shown from what was built, sent as built ---
    //! Run `command` to build only (buildonly). False, with the wallet's reason
    //! in `err`, when nothing was built.
    bool buildStep(const std::string& command, const UniValue& args, StakingStep::Built& built, QString& err);
    //! Let a built step go (dropbuilt): its coins are free again.
    void dropStep(const StakingStep::Built& built);
    //! PARTIAL: a step of several transactions ended with only the first ones
    //! sent; `err` then says what went out, what did not, and the next step.
    enum class StepResult { SENT, CANCELLED, FAILED, PARTIAL };
    //! The one way the page sends. `build` builds the step; `render` writes its
    //! confirmation from the build alone (empty: it cannot, and nothing is
    //! sent); `at_yes`, when given, is the one fact read again at Yes. Yes sends
    //! the built transactions byte for byte (sendbuilt); Cancel, closing the
    //! window, closing the wallet and shutdown let them go. If the node refuses
    //! the step because something it spends is gone, nothing was sent, and the
    //! person is offered to start again, which builds afresh and asks again.
    //! `unlock` is the caller's unlock, taken before the build: the wallet is
    //! locked again as soon as the step is held, since sending needs no key, and
    //! unlocked again (asking for the passphrase) only to build anew.
    //! `renews_statements` is false for a step that carries a statement it did
    //! not sign (a fee bump): building it again cannot renew an expired one, so
    //! that refusal offers no Start again.
    StepResult runStep(const QString& title, WalletModel::UnlockContext& unlock,
                       const std::function<bool(StakingStep::Built&, QString&)>& build,
                       const std::function<QString(const StakingStep::Built&)>& render,
                       const std::function<bool(const StakingStep::Built&, QString&)>& at_yes,
                       StakingStep::Built& sent, QString& err, const QString& again = QString(),
                       bool renews_statements = true);
    //! The words a confirmation needs beside the build; `name_wallet` names it.
    StakingStep::Words words(bool name_wallet) const;
    //! Whether `signer` stays under a third of all stake once it is lent all
    //! the stake key `controller` holds now, plus `bonding` bonded by the step.
    //! Read as it is now: a record lends whatever its key holds. False, with the
    //! reason in `why`, when it would not, or when it cannot be read.
    bool poolUnderAThird(const std::string& signer, const std::string& controller, int64_t bonding, QString& why);

    //! Kick a refresh onto the next event-loop turn so the tab switch paints
    //! first, never blocking the switch on the registry/chain RPC cascade. When
    //! force is false it also skips a re-run that would just redo the current
    //! result (same tip, refreshed a moment ago).
    void scheduleRefresh(bool force);
    bool m_refresh_pending{false};   //!< a deferred refresh is already queued
    int m_last_refresh_blocks{-1};   //!< tip height at the last completed refresh
    qint64 m_last_refresh_ms{0};     //!< wall-clock ms of the last completed refresh

    // --- The idle-stake question (Sequentia #446) ---
    //! A stake this wallet can sign for, that counts, and that nothing produces
    //! blocks with, earns nothing: the page asks its owner what to do with it,
    //! once at start-up and once when the page opens. It never acts without a
    //! click; "Not now" is kept for the stake it was given about
    //! (IdleStake::Remember, per chain, wallet and stake).
public:
    //! One reading of the stake state, made off the GUI thread.
    struct IdleRead {
        IdleStake::Reading reading;
        int wallets{1};          //!< wallets loaded on this node
    };
    //! The reads the rules need, through the node's RPC: safe on any thread.
    static IdleRead ReadIdle(interfaces::Node& node, const std::string& uri);
    //! Called once shutdown is requested: no new reading starts, every reading
    //! still running is waited for (with no time limit, serving this thread's
    //! queued calls meanwhile and logging while it waits), and any idle-stake
    //! question or confirmation on screen closes, so nothing touches a wallet
    //! after it is gone.
    static void WaitForIdleReads();
private:
    //! The node is synced: only then is a reading of the stake state worth asking from.
    bool canReadStakeState() const;
    //! A reading on the GUI thread, at a click.
    IdleStake::Reading readIdleStakes();
    //! A reading on a pool thread, handed to `done` on the GUI thread. The
    //! reads take the node's wallet list lock, which a wallet being loaded holds
    //! while it waits for the GUI thread, so they never run on it unprompted.
    void readIdleStakesAsync(std::function<void(const IdleRead&)> done);
    void applyIdleReading(const IdleRead& r);
    void updateEnableButton();
    void renderMyStake();
    void renderDelegationStatus();
    //! Ask about every idle stake not answered, one question each.
    void askAboutIdleStakes();
    void askAboutIdleStake(const IdleStake::Stake& stake, int index, int count, int wallets);
    //! The start-up question: once per start, as soon as the state can be read.
    void tryStartupIdleQuestion();
    //! Re-read the one stake. False (with the reason in `why`) when it is no
    //! longer idle or cannot be read.
    bool stillIdle(const std::string& pubkey, IdleStake::Stake& fresh, QString& why);
    //! The three answers. Each asks one confirmation, reads the stake again at
    //! Yes, and uses the page's own RPC for it. True only when the action went out.
    bool idleDelegate(const IdleStake::Stake& stake, const std::string& signer, QString& msg);
    //! On a public-committee chain this adds the stake's signing key first;
    //! elsewhere it only starts production. `start` false leaves production to the caller.
    bool idleSignYourself(const IdleStake::Stake& stake, QString& msg, bool start = true);
    bool idleWithdraw(const IdleStake::Stake& stake, QString& msg);
    //! The pools to suggest for this stake (it counts in the one-third line).
    IdleStake::Offer poolsToOffer(bool& ok, const IdleStake::Stake& stake);
    int64_t signRegistrationAtoms(const std::string& pubkey) const;
    QString describePayout(const IdleStake::Pool& pool) const;
    QString lockedUntil(const IdleStake::Stake& stake) const;
    QString walletName() const;
    QString walletLabel() const;
    //! The chain's genesis hash: what the answers are kept under.
    static QString chainId();
    bool m_idle_asking{false};         //!< a reading or a question is under way
    bool m_startup_ask_pending{false}; //!< the start-up question has not been asked yet
    std::set<std::string> m_idle_keys; //!< idle stakes at the last reading
    uint64_t m_idle_weight{0};         //!< their weight
    bool m_idle_startable{false};      //!< one of them could sign alone
    bool m_unloading{false};           //!< the wallet is being closed: ask nothing, close what is open
    //! A yes/cancel question over this page that closes by itself when the page
    //! is stopping (shutdown, or its wallet being closed).
    int confirmBox(const QString& title, const QString& text);
    //! After a window over this page closed because its wallet is being closed:
    //! give the main window focus, which lets the wallet be released.
    void handBackFocusIfUnloading();
    bool m_unstarted{false};           //!< a key has a signing key in force but this node does not produce with it
    //! Nothing more may touch the wallet: it is gone, or the node is shutting down.
    bool stopping() const;
    bool m_enable_default{false};      //!< "Start producing blocks" shown because production is off
    int m_wallet_count{1};
    uint64_t m_own_weight{0}, m_lent_weight{0};
    int m_lent_pools{0};
    bool m_deleg_none{false};          //!< the wallet stakes and delegates nothing
    QString m_deleg_status_text;
};

#endif // BITCOIN_QT_STAKINGPAGE_H
