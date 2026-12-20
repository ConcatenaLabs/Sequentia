// Copyright (c) 2011-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_WALLETMODEL_H
#define BITCOIN_QT_WALLETMODEL_H

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <key.h>
#include <script/standard.h>

#include <qt/walletmodeltransaction.h>

#include <interfaces/wallet.h>
#include <support/allocators/secure.h>

#include <vector>

#include <QObject>
#include <QPointer>

enum class OutputType;

class AddressTableModel;
class ClientModel;
class OptionsModel;
class PlatformStyle;
class RecentRequestsTableModel;
class SendCoinsRecipient;
class TransactionTableModel;
class WalletModelTransaction;

class CKeyID;
class COutPoint;
class CPubKey;
class uint256;

namespace interfaces {
class Node;
} // namespace interfaces
namespace wallet {
struct BlindDetails;
class CCoinControl;
} // namespace wallet

QT_BEGIN_NAMESPACE
class QTimer;
QT_END_NAMESPACE

/** Interface to Bitcoin wallet from Qt view code. */
class WalletModel : public QObject
{
    Q_OBJECT

public:
    explicit WalletModel(std::unique_ptr<interfaces::Wallet> wallet, ClientModel& client_model, const PlatformStyle *platformStyle, QObject *parent = nullptr);
    ~WalletModel();

    enum StatusCode // Returned by sendCoins
    {
        OK,
        InvalidAmount,
        InvalidAddress,
        AmountExceedsBalance,
        AmountWithFeeExceedsBalance,
        DuplicateAddress,
        TransactionCreationFailed, // Error returned when wallet is still locked
        AbsurdFee,
        PaymentRequestExpired,
        FeeListChanged // The fee is no longer accepted under the fee whitelist in force
    };

    enum EncryptionStatus
    {
        NoKeys,       // wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)
        Unencrypted,  // !wallet->IsCrypted()
        Locked,       // wallet->IsCrypted() && wallet->IsLocked()
        Unlocked      // wallet->IsCrypted() && !wallet->IsLocked()
    };

    OptionsModel *getOptionsModel();
    AddressTableModel *getAddressTableModel();
    TransactionTableModel *getTransactionTableModel();
    RecentRequestsTableModel *getRecentRequestsTableModel();

    std::set<CAsset> getAssetTypes() const;
    //! SEQUENTIA: the assets this wallet may offer as a fee asset — everything it
    //! holds except its reissuance tokens. A fee is paid to the block producer,
    //! into its coinbase, so a fee paid in an inflation key would hand the
    //! producer the authority to mint that asset. Any fraction of the token
    //! carries the whole power, so there is no small amount of it that is safe to
    //! part with, and no selector should ever offer one.
    std::set<CAsset> getFeePayableAssetTypes() const;
    EncryptionStatus getEncryptionStatus() const;

    // Check address for validity
    bool validateAddress(const QString &address);

    // Return status record for SendCoins, contains error id + information
    struct SendCoinsReturn
    {
        SendCoinsReturn(StatusCode _status = OK, QString _reasonCommitFailed = "")
            : status(_status),
              reasonCommitFailed(_reasonCommitFailed)
        {
        }
        StatusCode status;
        QString reasonCommitFailed;
    };

    // prepare transaction for getting txfee before sending coins
    SendCoinsReturn prepareTransaction(WalletModelTransaction &transaction, wallet::BlindDetails *blind_details, const wallet::CCoinControl& coinControl);

    // Send coins to a list of recipients
    SendCoinsReturn sendCoins(WalletModelTransaction &transaction, wallet::BlindDetails *blind_details);

    // Wallet encryption
    bool setWalletEncrypted(const SecureString& passphrase);
    // Passphrase only needed when unlocking
    bool setWalletLocked(bool locked, const SecureString &passPhrase=SecureString());
    bool changePassphrase(const SecureString &oldPass, const SecureString &newPass);

    // RAI object for unlocking wallet, returned by requestUnlock()
    class UnlockContext
    {
    public:
        UnlockContext(WalletModel *wallet, bool valid, bool relock);
        ~UnlockContext();

        bool isValid() const { return valid; }
        //! SEQUENTIA: lock the wallet again now, if this context unlocked it;
        //! nothing is left to do when it ends.
        void relockNow();

        // Copy constructor is disabled.
        UnlockContext(const UnlockContext&) = delete;
        // Move operator and constructor transfer the context
        UnlockContext(UnlockContext&& obj) { CopyFrom(std::move(obj)); }
        UnlockContext& operator=(UnlockContext&& rhs) { CopyFrom(std::move(rhs)); return *this; }
    private:
        //! Guarded: a context held across a modal dialog's event loop can
        //! outlive its model, should the model be deleted while that loop runs.
        QPointer<WalletModel> wallet;
        bool valid;
        mutable bool relock; // mutable, as it can be set to false by copying

        UnlockContext& operator=(const UnlockContext&) = default;
        void CopyFrom(UnlockContext&& rhs);
    };

    UnlockContext requestUnlock();

    //! SEQUENTIA: what the user settled on in the window that asked. The values
    //! arrive already chosen because the windows belong to the view: a model that
    //! opens dialogs is a model the dialogs must include back, which is a cycle
    //! the linter refuses and a layering the code should not want either.
    struct FeeChoice {
        CAsset fee_asset;
        //! Fee rate in reference fee atoms per kvB -- the unit
        //! CCoinControl::m_feerate carries, never one shown to anybody.
        CAmount reference_per_kvb{0};
    };
    struct ReplacementRequest {
        QString address;
        CAsset send_asset;
        CAmount amount{0};
        FeeChoice fee;
    };
    struct ChildRequest {
        uint32_t n{0};
        QString address;
        CAmount amount{0};
        FeeChoice fee;
    };

    bool bumpFee(uint256 hash, const FeeChoice& fee, uint256& new_hash);
    // Sequentia CPFP "Speed up": true if `hash` is an unconfirmed tx with a spendable
    // wallet-owned output a child fee can be attached to.
    bool canDoCPFP(uint256 hash);
    // Build, sign, and broadcast a child-pays-for-parent tx spending the parent's unconfirmed
    // wallet-owned output (paying the child fee in that output's own asset).
    bool createChildPaysForParent(uint256 parentHash, const ChildRequest& req, uint256& childHash);
    // Build, sign, and broadcast an opt-in-RBF replacement that re-pins this tx's inputs but sends
    // brand-new outputs (a different address/asset/amount) — to correct a still-unconfirmed payment.
    bool replaceTransaction(uint256 hash, const ReplacementRequest& req, uint256& new_hash);
    //! SEQUENTIA: draft a candidate replacement for `hash` -- build it, do not
    //! commit it -- and report its virtual size, so a replacement can be priced
    //! before it is made. A fee is a price on size and the size is not known
    //! until the wallet has selected coins for it, which is why this cannot be
    //! computed in the dialog that asks for the fee.
    //!
    //! Reports failure by return value and `error` rather than through the
    //! message() signal prepareTransaction() raises: this runs while the user is
    //! still typing, and a modal box per keystroke is not a fee estimate.
    //! SEQUENTIA: the same for a fee bump, which the wallet builds itself. The
    //! draft IS the transaction that would be sent, so the size and the fee
    //! reported here are the real ones rather than an approximation of them.
    bool probeBumpSize(const uint256& hash,
                       const CAsset& fee_asset,
                       CAmount reference_per_kvb,
                       int64_t& vsize_out,
                       CAmount& fee_out,
                       QString& error);

    //! SEQUENTIA: the same for a child-pays-for-parent child spending output `n`
    //! of `parentHash`. The child's size is what turns its fee rate into a fee,
    //! and the package figure the user is shown is only as good as it.
    bool probeChildSize(const uint256& parentHash,
                        uint32_t n,
                        const QString& address,
                        CAmount amount,
                        const CAsset& fee_asset,
                        CAmount reference_per_kvb,
                        int64_t& vsize_out,
                        QString& error);
    bool probeReplacementSize(const uint256& hash,
                              const QString& address,
                              const CAsset& send_asset,
                              CAmount amount,
                              const CAsset& fee_asset,
                              CAmount reference_per_kvb,
                              int64_t& vsize_out,
                              QString& error);
    bool displayAddress(std::string sAddress);

    static bool isWalletEnabled();

    interfaces::Node& node() const { return m_node; }
    interfaces::Wallet& wallet() const { return *m_wallet; }
    ClientModel& clientModel() const { return *m_client_model; }
    void setClientModel(ClientModel* client_model);

    QString getWalletName() const;
    QString getDisplayName() const;

    bool isMultiwallet();

    AddressTableModel* getAddressTableModel() const { return addressTableModel; }

    void refresh(bool pk_hash_only = false);

    uint256 getLastBlockProcessed() const;

private:
    std::unique_ptr<interfaces::Wallet> m_wallet;
    std::unique_ptr<interfaces::Handler> m_handler_unload;
    std::unique_ptr<interfaces::Handler> m_handler_status_changed;
    std::unique_ptr<interfaces::Handler> m_handler_address_book_changed;
    std::unique_ptr<interfaces::Handler> m_handler_transaction_changed;
    std::unique_ptr<interfaces::Handler> m_handler_show_progress;
    std::unique_ptr<interfaces::Handler> m_handler_watch_only_changed;
    std::unique_ptr<interfaces::Handler> m_handler_can_get_addrs_changed;
    ClientModel* m_client_model;
    interfaces::Node& m_node;

    bool fHaveWatchOnly;
    bool fForceCheckBalanceChanged{false};

    // Wallet has an options model for wallet-specific options
    // (transaction fee, for example)
    OptionsModel *optionsModel;

    AddressTableModel *addressTableModel;
    TransactionTableModel *transactionTableModel;
    RecentRequestsTableModel *recentRequestsTableModel;

    // Cache some values to be able to detect changes
    interfaces::WalletBalances m_cached_balances;
    std::set<CAsset> cached_asset_types;
    EncryptionStatus cachedEncryptionStatus;
    QTimer* timer;

    // Block hash denoting when the last balance update was done.
    uint256 m_cached_last_update_tip{};

    void subscribeToCoreSignals();
    void unsubscribeFromCoreSignals();
    void checkBalanceChanged(const interfaces::WalletBalances& new_balances);

Q_SIGNALS:
    // Signal that balance in wallet changed
    void balanceChanged(const interfaces::WalletBalances& balances);

    // Signal that the set of possessed asset types changed
    void assetTypesChanged();

    // Encryption status of wallet changed
    void encryptionStatusChanged();

    // Signal emitted when wallet needs to be unlocked
    // It is valid behaviour for listeners to keep the wallet locked after this signal;
    // this means that the unlocking failed or was cancelled.
    void requireUnlock();

    // Fired when a message should be reported to the user
    void message(const QString &title, const QString &message, unsigned int style);

    // Coins sent: from wallet, to recipient, in (serialized) transaction:
    void coinsSent(WalletModel* wallet, SendAssetsRecipient recipient, QByteArray transaction);

    // Show progress dialog e.g. for rescan
    void showProgress(const QString &title, int nProgress);

    // Watch-only address added
    void notifyWatchonlyChanged(bool fHaveWatchonly);

    // Signal that wallet is about to be removed
    void unload();

    // Notify that there are now keys in the keypool
    void canGetAddressesChanged();

    void timerTimeout();

public Q_SLOTS:
    /* Starts a timer to periodically update the balance */
    void startPollBalance();

    /* Wallet status might have changed */
    void updateStatus();
    /* New transaction, or transaction changed status */
    void updateTransaction();
    /* New, updated or removed address book entry */
    void updateAddressBook(const QString &address, const QString &label, bool isMine, const QString &purpose, int status);
    /* Watch-only added */
    void updateWatchOnlyFlag(bool fHaveWatchonly);
    /* Current, immature or unconfirmed balance might have changed - emit 'balanceChanged' if so */
    void pollBalanceChanged();
};

#endif // BITCOIN_QT_WALLETMODEL_H
