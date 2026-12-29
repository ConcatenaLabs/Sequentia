// Copyright (c) 2011-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/overviewpage.h>
#include <qt/forms/ui_overviewpage.h>

#include <qt/bitcoinunits.h>
#include <qt/clientmodel.h>
#include <qt/guiconstants.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <key_io.h>
#include <qt/parentchaintxmodel.h>
#include <qt/transactionfilterproxy.h>
#include <QConcatenateTablesProxyModel>
#include <qt/transactionoverviewwidget.h>
#include <qt/transactiontablemodel.h>
#include <qt/walletmodel.h>

#include <interfaces/node.h>
#include <policy/policy.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/system.h>

#include <QAbstractItemDelegate>
#include <QApplication>
#include <QColor>
#include <QDateTime>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPainter>
#include <QPointer>
#include <QPushButton>
#include <QStatusTipEvent>
#include <QMenu>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <map>
#include <set>
#include <thread>
#include <vector>

#define DECORATION_SIZE 54
#define NUM_ITEMS 5

Q_DECLARE_METATYPE(interfaces::WalletBalances)

class TxViewDelegate : public QAbstractItemDelegate
{
    Q_OBJECT
public:
    explicit TxViewDelegate(const PlatformStyle *_platformStyle, QObject *parent=nullptr):
        QAbstractItemDelegate(parent), unit(BitcoinUnits::BTC),
        platformStyle(_platformStyle)
    {
        connect(this, &TxViewDelegate::width_changed, this, &TxViewDelegate::sizeHintChanged);
    }

    inline void paint(QPainter *painter, const QStyleOptionViewItem &option,
                      const QModelIndex &index ) const override
    {
        painter->save();

        QIcon icon = qvariant_cast<QIcon>(index.data(TransactionTableModel::RawDecorationRole));
        QRect mainRect = option.rect;
        QRect decorationRect(mainRect.topLeft(), QSize(DECORATION_SIZE, DECORATION_SIZE));
        int xspace = DECORATION_SIZE + 8;
        int ypad = 6;
        int halfheight = (mainRect.height() - 2*ypad)/2;
        QRect amountRect(mainRect.left() + xspace, mainRect.top()+ypad, mainRect.width() - xspace, halfheight);
        QRect addressRect(mainRect.left() + xspace, mainRect.top()+ypad+halfheight, mainRect.width() - xspace, halfheight);
        icon = platformStyle->SingleColorIcon(icon);
        icon.paint(painter, decorationRect);

        QDateTime date = index.data(TransactionTableModel::DateRole).toDateTime();
        QString address = index.data(Qt::DisplayRole).toString();
        qint64 amount = index.data(TransactionTableModel::AmountRole).toLongLong();
        bool confirmed = index.data(TransactionTableModel::ConfirmedRole).toBool();
        QVariant value = index.data(Qt::ForegroundRole);
        QColor foreground = option.palette.color(QPalette::Text);
        if(value.canConvert<QBrush>())
        {
            QBrush brush = qvariant_cast<QBrush>(value);
            foreground = brush.color();
        }

        if (index.data(TransactionTableModel::WatchonlyRole).toBool()) {
            QIcon iconWatchonly = qvariant_cast<QIcon>(index.data(TransactionTableModel::WatchonlyDecorationRole));
            QRect watchonlyRect(addressRect.left(), addressRect.top(), 16, addressRect.height());
            iconWatchonly = platformStyle->TextColorIcon(iconWatchonly);
            iconWatchonly.paint(painter, watchonlyRect);
            addressRect.setLeft(addressRect.left() + watchonlyRect.width() + 5);
        }

        painter->setPen(foreground);
        QRect boundingRect;
        painter->drawText(addressRect, Qt::AlignLeft | Qt::AlignVCenter, address, &boundingRect);

        if(amount < 0)
        {
            foreground = COLOR_NEGATIVE;
        }
        else if(!confirmed)
        {
            foreground = COLOR_UNCONFIRMED;
        }
        else
        {
            foreground = option.palette.color(QPalette::Text);
        }
        painter->setPen(foreground);
        QString amountText = index.sibling(index.row(), TransactionTableModel::Amount).data(Qt::DisplayRole).toString();

        QRect amount_bounding_rect;
        painter->drawText(amountRect, Qt::AlignRight | Qt::AlignVCenter, amountText, &amount_bounding_rect);

        painter->setPen(option.palette.color(QPalette::Text));
        QRect date_bounding_rect;
        painter->drawText(amountRect, Qt::AlignLeft | Qt::AlignVCenter, GUIUtil::dateTimeStr(date), &date_bounding_rect);

        // 0.4*date_bounding_rect.width() is used to visually distinguish a date from an amount.
        const int minimum_width = 1.4 * date_bounding_rect.width() + amount_bounding_rect.width();
        const auto search = m_minimum_width.find(index.row());
        if (search == m_minimum_width.end() || search->second != minimum_width) {
            m_minimum_width[index.row()] = minimum_width;
            Q_EMIT width_changed(index);
        }

        painter->restore();
    }

    inline QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override
    {
        const auto search = m_minimum_width.find(index.row());
        const int minimum_text_width = search == m_minimum_width.end() ? 0 : search->second;
        return {DECORATION_SIZE + 8 + minimum_text_width, DECORATION_SIZE};
    }

    int unit;

Q_SIGNALS:
    //! An intermediate signal for emitting from the `paint() const` member function.
    void width_changed(const QModelIndex& index) const;

private:
    const PlatformStyle* platformStyle;
    mutable std::map<int, int> m_minimum_width;
};

#include <qt/overviewpage.moc>

namespace {
// Columns of the per-asset balances table. Pending/Immature are hidden when no asset has
// any such amount, so the common case reads as a clean Asset | Available | Value table.
enum AssetCol { COL_ASSET = 0, COL_ID, COL_AVAILABLE, COL_PENDING, COL_IMMATURE, COL_VALUE, COL_COUNT };
} // namespace

OverviewPage::OverviewPage(const PlatformStyle *platformStyle, QWidget *parent) :
    QWidget(parent),
    ui(new Ui::OverviewPage),
    clientModel(nullptr),
    walletModel(nullptr),
    m_platform_style{platformStyle},
    txdelegate(new TxViewDelegate(platformStyle, this))
{
    ui->setupUi(this);

    m_balances.balance[::policyAsset] = -1;

    // use a SingleColorIcon for the "out of sync warning" icon
    QIcon icon = m_platform_style->SingleColorIcon(QStringLiteral(":/icons/warning"));
    ui->labelTransactionsStatus->setIcon(icon);
    ui->labelWalletStatus->setIcon(icon);

    // Recent transactions
    m_parent_tx_model = new ParentChainTxModel(this);

    ui->listTransactions->setItemDelegate(txdelegate);
    ui->listTransactions->setIconSize(QSize(DECORATION_SIZE, DECORATION_SIZE));
    // Room for two rows, not NUM_ITEMS of them. The list scrolls, so a taller
    // minimum buys nothing but window height -- and the page's minimum is the
    // window's minimum, which on a laptop screen is what pushes the bottom of
    // every OTHER tab (the Send button, most visibly) off the display.
    ui->listTransactions->setMinimumHeight(2 * (DECORATION_SIZE + 2));
    ui->listTransactions->setAttribute(Qt::WA_MacShowFocusRect, false);

    connect(ui->listTransactions, &TransactionOverviewWidget::clicked, this, &OverviewPage::handleTransactionClicked);

    // Sequentia: the Overview does not duplicate the Transactions tab — the Balances
    // table owns this page and stretches into it; the full, filterable history (native
    // Bitcoin included) lives in the Transactions tab. The list machinery above stays
    // wired (harmless, unshown) so the transactionClicked signal keeps its consumers.
    ui->frame_2->setVisible(false);

    // start with displaying the "out of sync" warnings
    showOutOfSyncWarning(true);
    connect(ui->labelWalletStatus, &QPushButton::clicked, this, &OverviewPage::outOfSyncWarningClicked);
    connect(ui->labelTransactionsStatus, &QPushButton::clicked, this, &OverviewPage::outOfSyncWarningClicked);

    // --- Sequentia network status panel (Bitcoin anchor + staking / producer) ---
    {
        QFrame* seqFrame = new QFrame(this);
        seqFrame->setFrameShape(QFrame::StyledPanel);
        QVBoxLayout* seqLayout = new QVBoxLayout(seqFrame);
        seqLayout->setContentsMargins(10, 6, 10, 6);
        QLabel* seqTitle = new QLabel(tr("Sequentia network"), seqFrame);
        QFont stf = seqTitle->font(); stf.setBold(true); seqTitle->setFont(stf);
        seqLayout->addWidget(seqTitle);
        m_anchor_label = new QLabel(tr("Bitcoin anchor: ..."), seqFrame);
        m_anchor_label->setWordWrap(true);
        m_anchor_label->setToolTip(tr("Every Sequentia block points at a recent Bitcoin block — its \"anchor\". "
                                      "This borrows Bitcoin's ordering of history: to rewrite Sequentia you would "
                                      "have to rewrite Bitcoin. When Bitcoin is settling a change of its own, new "
                                      "Sequentia blocks pause briefly and resume on their own."));
        seqLayout->addWidget(m_anchor_label);
        m_staking_label = new QLabel(tr("Staking: ..."), seqFrame);
        m_staking_label->setWordWrap(true);
        m_staking_label->setToolTip(tr("Staking makes this node a block producer: the more %1 you stake, the more "
                                       "often you are chosen to produce a block and collect its fees. The stake "
                                       "stays yours the whole time. Set it up in the Staking tab.")
                                        .arg(BitcoinUnits::policyAssetTicker()));
        seqLayout->addWidget(m_staking_label);
        m_finality_label = new QLabel(tr("Finality: ..."), seqFrame);
        m_finality_label->setWordWrap(true);
        m_finality_label->setToolTip(tr("A checkpoint of Sequentia's history is written on Bitcoin. Once it is "
                                        "buried deep enough there, everything below it is final: it can no longer "
                                        "change, no matter what happens on Bitcoin above it."));
        seqLayout->addWidget(m_finality_label);
        if (QVBoxLayout* top = qobject_cast<QVBoxLayout*>(layout())) {
            top->insertWidget(1, seqFrame); // after labelAlerts (index 0), above the balances row
        }
    }

    // Sequentia: what the whole wallet is worth, above the per-asset rows. With
    // several assets in play a bare list of amounts answers "how much of each",
    // never "how much do I have" — that is this line's job.
    {
        m_total_value = new QLabel(ui->frame);
        QFont f = m_total_value->font();
        m_headline_point_size = f.pointSizeF() * 1.9;
        f.setPointSizeF(m_headline_point_size);
        f.setBold(true);
        m_total_value->setFont(f);
        m_total_value->setVisible(false);
        // Row 1 of the panel: under the "Balances" title, above the amounts.
        ui->verticalLayout_4->insertWidget(1, m_total_value);
    }

    // Sequentia: replace the old amount+id label grid (where a token quantity and a 64-hex
    // asset id ran together with no headers — you could not tell which was which) with a
    // proper labelled table: Asset | Available | Pending | Immature | Value. The scroll-area
    // grid is retired; the table carries its own scrollbar when there are many assets.
    {
        ui->scrollArea->setVisible(false);

        m_asset_table = new QTableWidget(0, COL_COUNT, ui->frame);
        m_asset_table->setObjectName(QStringLiteral("assetBalances"));
        m_asset_table->setHorizontalHeaderLabels({tr("Asset name"), tr("Asset id"), tr("Available"), tr("Pending"), tr("Immature"), tr("Value")});
        // Name is short; the id gets the stretch and elides with "…" when narrowed
        // (the full id is always on hover), so the two are never confused with the
        // amount and each has its own resizable column.
        m_asset_table->horizontalHeader()->setSectionResizeMode(COL_ASSET, QHeaderView::ResizeToContents);
        m_asset_table->horizontalHeader()->setSectionResizeMode(COL_ID, QHeaderView::Stretch);
        m_asset_table->horizontalHeader()->setSectionResizeMode(COL_AVAILABLE, QHeaderView::ResizeToContents);
        m_asset_table->horizontalHeader()->setSectionResizeMode(COL_PENDING, QHeaderView::ResizeToContents);
        m_asset_table->horizontalHeader()->setSectionResizeMode(COL_IMMATURE, QHeaderView::ResizeToContents);
        m_asset_table->horizontalHeader()->setSectionResizeMode(COL_VALUE, QHeaderView::ResizeToContents);
        m_asset_table->horizontalHeader()->setHighlightSections(false);
        m_asset_table->setTextElideMode(Qt::ElideMiddle);
        m_asset_table->verticalHeader()->setVisible(false);
        m_asset_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        // An asset id is 64 characters that have to be retyped exactly to be used
        // anywhere else, and the column elides them. Read-only was right; unreachable
        // was not.
        m_asset_table->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(m_asset_table, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
            QTableWidgetItem* cell = m_asset_table->itemAt(pos);
            if (!cell) return;
            const int row = cell->row();
            QTableWidgetItem* id_item = m_asset_table->item(row, COL_ID);
            QTableWidgetItem* name_item = m_asset_table->item(row, COL_ASSET);
            // While the menu is open, a balance update can rebuild the table and a
            // wallet unload can delete the page with it: the menu keeps copies of
            // the texts, belongs to no widget of the page, and runs no event loop
            // of its own.
            auto* menu = new QMenu;
            menu->setAttribute(Qt::WA_DeleteOnClose);
            // The id is what a command line or another wallet needs, so it leads.
            if (id_item) {
                const QString id = id_item->text();
                menu->addAction(tr("Copy asset id"), [id] { GUIUtil::setClipboard(id); });
            }
            if (name_item) {
                const QString name = name_item->text();
                menu->addAction(tr("Copy asset name"), [name] { GUIUtil::setClipboard(name); });
            }
            if (cell != id_item && cell != name_item && !cell->text().isEmpty()) {
                const QString amount = cell->text();
                menu->addAction(tr("Copy amount"), [amount] { GUIUtil::setClipboard(amount); });
            }
            if (menu->isEmpty()) {
                delete menu;
                return;
            }
            menu->popup(m_asset_table->viewport()->mapToGlobal(pos));
        });
        m_asset_table->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_asset_table->setSelectionMode(QAbstractItemView::NoSelection);
        m_asset_table->setFocusPolicy(Qt::NoFocus);
        m_asset_table->setShowGrid(false);
        m_asset_table->setWordWrap(false);
        m_asset_table->setAlternatingRowColors(true);
        m_asset_table->setMinimumHeight(80); // it scrolls; see listTransactions above
        // Insert where the retired scroll area sat: under the total-value headline, above the
        // tBTC separator/label that setBalance appends below the asset rows.
        ui->verticalLayout_4->insertWidget(2, m_asset_table, /*stretch=*/1);
        // With no holdings the table hides itself, and with nothing left in the
        // layout that wants the freed height, QVBoxLayout spreads it evenly
        // BETWEEN the remaining labels -- the scattered, gap-riddled Overview
        // this page showed on every empty wallet. This trailing spacer is the
        // anchor that absorbs it instead, keeping the content packed at the top.
        // Stretch 0 is deliberate: a nonzero factor would compete with the
        // table's own stretch and leave the table half-height on a wallet that
        // does have assets, whereas a zero-stretch spacer only expands once no
        // stretchy item is left -- which is exactly the empty-wallet case.
        ui->verticalLayout_4->addStretch(0);
    }

    // Parent-chain (Bitcoin testnet4) status line. The tBTC balance itself lives as a row
    // of the balances table (populateAssetTable) and inside the headline total, like any
    // other asset — this label only carries the states that have no row to live in:
    // "loading", "scanning" and "not connected to Bitcoin Core". Hidden otherwise.
    {
        m_btc_label = new QLabel(tr("Bitcoin (testnet4): loading..."), ui->frame);
        m_btc_label->setWordWrap(true);
        m_btc_label->setStyleSheet("color:#9b988e;");
        m_btc_label->setToolTip(tr("Your Sequentia receiving address is also a Bitcoin testnet4 address, so the same "
                                   "address can hold real testnet Bitcoin (tBTC). This amount is scanned from the "
                                   "Bitcoin testnet4 chain; it is not a Sequentia balance and spending it requires a "
                                   "Bitcoin node."));
        // Directly under the balances table, above the trailing stretch -- appending
        // after the stretch would strand the line at the bottom of the page, detached
        // from the balances it qualifies.
        ui->verticalLayout_4->insertWidget(3, m_btc_label);
    }
    m_seq_status_timer = new QTimer(this);
    m_seq_status_timer->setObjectName(QStringLiteral("seqStatusTimer"));
    m_seq_status_timer->setInterval(8000);
    connect(m_seq_status_timer, &QTimer::timeout, this, &OverviewPage::updateSeqStatus);
}

void OverviewPage::handleTransactionClicked(const QModelIndex &index)
{
    if(filter)
        Q_EMIT transactionClicked(filter->mapToSource(index));
}

void OverviewPage::setPrivacy(bool privacy)
{
    m_privacy = privacy;
    if (m_balances.balance[::policyAsset] != -1) {
        setBalance(m_balances);
    }

    ui->listTransactions->setVisible(!m_privacy);

    const QString status_tip = m_privacy ? tr("Privacy mode activated for the Overview tab. To unmask the values, uncheck Settings->Mask values.") : "";
    setStatusTip(status_tip);
    QStatusTipEvent event(status_tip);
    QApplication::sendEvent(this, &event);
}

OverviewPage::~OverviewPage()
{
    delete ui;
}

void OverviewPage::setBalance(const interfaces::WalletBalances& balances)
{
    // A Bitcoin scan's result can arrive after shutdown has deleted the wallet's
    // model (the page outlives it): then there is no balance to show.
    if (!walletModel) return;
    int unit = walletModel->getOptionsModel()->getDisplayUnit();
    m_balances = balances;

    const QString refCur = walletModel->getOptionsModel()->getReferenceCurrency();

    // The headline: everything spendable plus everything still confirming, valued
    // in one number. Hidden in privacy mode (it would unmask the masked rows).
    if (m_total_value) {
        const CAmountMap all = walletModel->wallet().privateKeysDisabled()
            ? balances.watch_only_balance + balances.unconfirmed_watch_only_balance + balances.immature_watch_only_balance
            : balances.balance + balances.unconfirmed_balance + balances.immature_balance;
        // Parent-chain bitcoin at this wallet's addresses counts as part of what the
        // wallet is worth — it is money the wallet's keys control, whatever chain it
        // sits on. It is not a CAsset, so it rides beside the map, at the feed's bitcoin price.
        const double btc_whole = m_btc_amount > 0 ? m_btc_amount / double(COIN) : 0.0;
        bool holds_anything = btc_whole > 0.0;
        for (const auto& it : all) if (it.second > 0) { holds_anything = true; break; }

        QString text;
        QFont f = m_total_value->font();
        if (!holds_anything) {
            // An empty wallet holds no assets — not "0 of the native one". Say that
            // plainly instead of leaving the rows to imply it with dashes.
            text = tr("No assets yet");
            f.setPointSizeF(m_headline_point_size * 0.62);
            m_total_value->setStyleSheet("color:#9b988e;");
            m_total_value->setToolTip(tr("Anything you receive shows up here, each asset on its own line. "
                                         "Use the Receive tab to get an address."));
        } else {
            text = GUIUtil::formatMultiAssetReferenceApprox(all, refCur, btc_whole);
            f.setPointSizeF(m_headline_point_size);
            m_total_value->setStyleSheet(QString());
            m_total_value->setToolTip(tr("Everything in this wallet, valued at the latest prices the node has — "
                                         "including Bitcoin found at your addresses on the parent chain. "
                                         "Assets with no published price are not counted."));
        }
        m_total_value->setFont(f);
        m_total_value->setText(m_privacy ? QString() : text);
        m_total_value->setVisible(!m_privacy && !text.isEmpty());
    }

    populateAssetTable(balances, unit, refCur);
}

void OverviewPage::populateAssetTable(const interfaces::WalletBalances& balances, int unit, const QString& refCur)
{
    if (!m_asset_table) return;

    QTableWidget* t = m_asset_table;
    t->setRowCount(0);

    bool anyPending = false;
    bool anyImmature = false;

    // Amount in map `m` for asset `a`, 0 if absent.
    auto get = [](const CAmountMap& m, const CAsset& a) -> CAmount {
        auto it = m.find(a);
        return it != m.end() ? it->second : 0;
    };
    // A right-aligned amount cell, blank for zero, masked in privacy mode. The asset name is
    // in the Asset column, so the number itself is rendered without any asset suffix.
    auto amountCell = [&](const CAsset& asset, CAmount v) -> QTableWidgetItem* {
        QString s;
        if (m_privacy && v > 0) s = QString::fromUtf8("\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2"); // "••••"
        else if (v > 0)         s = GUIUtil::formatAssetAmount(asset, v, unit, BitcoinUnits::SeparatorStyle::ALWAYS, false);
        auto* item = new QTableWidgetItem(s);
        item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        return item;
    };
    auto addRow = [&](const CAsset& asset, CAmount avail, CAmount pending, CAmount immature, const QString& suffix) {
        const CAmount total = avail + pending + immature;
        if (total <= 0) return;
        const int row = t->rowCount();
        t->insertRow(row);

        // Asset name (registry) and asset id (the 64-hex identity) now live in two
        // separate columns. When the registry has not named the asset, the name cell
        // says "N/A" and explains in a tooltip why; the id is always shown in full,
        // eliding with "…" only when the column is dragged narrow.
        const bool named = GUIUtil::assetIsNamed(asset);
        const QString fullId = QString::fromStdString(asset.GetHex());
        const QString name = GUIUtil::assetDisplayName(asset);

        auto* a0 = new QTableWidgetItem((named ? name : tr("N/A")) + suffix);
        CAsset minted;
        if (GUIUtil::isReissuanceToken(asset, &minted)) {
            // Named after what it mints, because that is the only thing about a
            // token a holder needs to recognise -- and the balance column beside
            // it reads as an amount when it is really a key.
            a0->setToolTip(tr("The inflation key for %1. Holding any amount of it mints that asset "
                              "without limit, and reissuing never uses it up. Whoever you send it to "
                              "gains the same power, and you cannot take it back.")
                               .arg(GUIUtil::assetIsNamed(minted)
                                        ? GUIUtil::assetDisplayName(minted)
                                        : QString::fromStdString(minted.GetHex())));
        } else if (named) {
            a0->setToolTip(name);
        } else {
            a0->setForeground(QColor("#9b988e"));
            a0->setToolTip(tr("No registered name yet. An asset's name comes from the asset registry once "
                              "its issuer publishes the proof file on their domain and registers it; until "
                              "then wallets can only show its id."));
        }
        t->setItem(row, COL_ASSET, a0);

        auto* aid = new QTableWidgetItem(fullId);
        aid->setToolTip(fullId);
        t->setItem(row, COL_ID, aid);

        t->setItem(row, COL_AVAILABLE, amountCell(asset, avail));
        t->setItem(row, COL_PENDING, amountCell(asset, pending));
        t->setItem(row, COL_IMMATURE, amountCell(asset, immature));
        if (pending > 0) anyPending = true;
        if (immature > 0) anyImmature = true;

        // Value of everything held of this asset (available + pending + immature) in the
        // chosen reference currency. Blank ("—", muted) when the asset has no published price
        // or is itself the reference. Suppressed in privacy mode (it would unmask the amount).
        QString val;
        if (!m_privacy) val = GUIUtil::formatReferenceApprox(asset, total, refCur);
        auto* v = new QTableWidgetItem(val.isEmpty() ? QString::fromUtf8("\xE2\x80\x94") : val); // "—"
        v->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        if (val.isEmpty()) v->setForeground(QColor("#9b988e"));
        t->setItem(row, COL_VALUE, v);
    };
    // Add one row per asset held across the three maps, native (tSEQ/SEQ) first, then the rest
    // in id order. `suffix` marks watch-only rows.
    auto addSection = [&](const CAmountMap& avail, const CAmountMap& pending, const CAmountMap& immature, const QString& suffix) {
        std::vector<CAsset> order;
        std::set<CAsset> seen;
        auto consider = [&](const CAsset& a) { if (seen.insert(a).second) order.push_back(a); };
        if (get(avail, ::policyAsset) + get(pending, ::policyAsset) + get(immature, ::policyAsset) > 0) consider(::policyAsset);
        for (const auto& it : avail)    if (it.second > 0) consider(it.first);
        for (const auto& it : pending)  if (it.second > 0) consider(it.first);
        for (const auto& it : immature) if (it.second > 0) consider(it.first);
        for (const CAsset& a : order) addRow(a, get(avail, a), get(pending, a), get(immature, a), suffix);
    };

    // Parent-chain bitcoin sits in the same table as everything else — it is money at
    // this wallet's addresses like any other row — but it is not a CAsset: its numbers
    // come from the periodic parent-chain scan, not from the wallet. When present it is
    // ALWAYS the first row, above the native asset: it is the money a newcomer already
    // knows. Zero and unknown both drop the row, exactly as a zero asset drops its own.
    if (m_btc_amount > 0) {
        const int row = t->rowCount();
        t->insertRow(row);

        auto* name = new QTableWidgetItem(GUIUtil::parentBtcTicker());
        {
            // The one asset with a fixed seat wears it visibly: bold, same table.
            QFont bf = name->font();
            bf.setBold(true);
            name->setFont(bf);
        }
        name->setToolTip(tr("Your Sequentia receiving address is also a Bitcoin testnet4 address, so the same "
                            "address can hold real testnet Bitcoin (tBTC). Scanned from the Bitcoin testnet4 "
                            "chain across %1 of your addresses; confirmed outputs only. It is not a Sequentia "
                            "asset, and spending it requires a Bitcoin node.").arg(m_btc_addresses));
        t->setItem(row, COL_ASSET, name);

        auto* origin = new QTableWidgetItem(tr("Bitcoin (testnet4) — parent chain"));
        origin->setForeground(QColor("#9b988e"));
        origin->setToolTip(name->toolTip());
        t->setItem(row, COL_ID, origin);

        QString s;
        if (m_privacy) s = QString::fromUtf8("\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2\xE2\x80\xA2"); // "••••"
        else s = BitcoinUnits::format(BitcoinUnits::BTC, m_btc_amount, false, BitcoinUnits::SeparatorStyle::ALWAYS);
        auto* avail = new QTableWidgetItem(s);
        avail->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        {
            QFont bf = avail->font();
            bf.setBold(true);
            avail->setFont(bf);
        }
        t->setItem(row, COL_AVAILABLE, avail);
        t->setItem(row, COL_PENDING, new QTableWidgetItem(QString()));
        t->setItem(row, COL_IMMATURE, new QTableWidgetItem(QString()));

        QString val;
        if (!m_privacy) val = GUIUtil::formatReferenceApproxByLabel(QStringLiteral("BTC"), m_btc_amount / double(COIN), refCur);
        auto* v = new QTableWidgetItem(val.isEmpty() ? QString::fromUtf8("\xE2\x80\x94") : val); // "—"
        v->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        if (val.isEmpty()) v->setForeground(QColor("#9b988e"));
        t->setItem(row, COL_VALUE, v);
    }

    if (walletModel->wallet().privateKeysDisabled()) {
        // Watch-only wallet: the "watch-only" maps are the only balances it has.
        addSection(balances.watch_only_balance, balances.unconfirmed_watch_only_balance, balances.immature_watch_only_balance, QString());
    } else {
        addSection(balances.balance, balances.unconfirmed_balance, balances.immature_balance, QString());
        // Any watch-only holdings follow, tagged so they are not confused with spendable ones.
        addSection(balances.watch_only_balance, balances.unconfirmed_watch_only_balance, balances.immature_watch_only_balance, tr(" (watch-only)"));
    }

    // Hide the Pending/Immature columns entirely when nothing needs them, so the everyday case
    // reads as a clean Asset | Available | Value table.
    t->setColumnHidden(COL_PENDING, !anyPending);
    t->setColumnHidden(COL_IMMATURE, !anyImmature);
    // With no holdings the "No assets yet" headline says it; an empty header-only grid would
    // just be noise, so hide the table until there is at least one row.
    t->setVisible(t->rowCount() > 0);
    t->resizeRowsToContents();

    // Remember what we just drew, so the status-timer refresh can tell whether a later
    // registry/price update would actually change anything before rebuilding.
    m_asset_sig = assetTableSignature(balances, refCur);
}

QString OverviewPage::assetTableSignature(const interfaces::WalletBalances& balances, const QString& refCur) const
{
    if (!walletModel) return QString();
    auto get = [](const CAmountMap& m, const CAsset& a) -> CAmount {
        auto it = m.find(a);
        return it != m.end() ? it->second : 0;
    };
    QString sig = refCur + (m_privacy ? QStringLiteral("|P") : QStringLiteral("|."));
    auto section = [&](const CAmountMap& av, const CAmountMap& pe, const CAmountMap& im) {
        std::set<CAsset> seen;
        auto one = [&](const CAsset& a) {
            if (!seen.insert(a).second) return;
            const CAmount tot = get(av, a) + get(pe, a) + get(im, a);
            if (tot <= 0) return;
            sig += QStringLiteral("|") + GUIUtil::assetDisplayName(a)
                 + QStringLiteral("=") + GUIUtil::formatReferenceApprox(a, tot, refCur);
        };
        for (const auto& it : av) if (it.second > 0) one(it.first);
        for (const auto& it : pe) if (it.second > 0) one(it.first);
        for (const auto& it : im) if (it.second > 0) one(it.first);
    };
    if (walletModel->wallet().privateKeysDisabled()) {
        section(balances.watch_only_balance, balances.unconfirmed_watch_only_balance, balances.immature_watch_only_balance);
    } else {
        section(balances.balance, balances.unconfirmed_balance, balances.immature_balance);
        section(balances.watch_only_balance, balances.unconfirmed_watch_only_balance, balances.immature_watch_only_balance);
    }
    // The tBTC row renders from the scan state, so its inputs fingerprint too — a fresh
    // scan or a bitcoin price move must count as "the table changed".
    if (m_btc_amount > 0) {
        sig += QStringLiteral("|tBTC:") + QString::number(m_btc_amount)
             + QStringLiteral("=") + GUIUtil::formatReferenceApproxByLabel(QStringLiteral("BTC"), m_btc_amount / double(COIN), refCur);
    }
    return sig;
}

// show/hide watch-only labels
void OverviewPage::updateWatchOnlyLabels(bool showWatchOnly)
{
    ui->labelSpendable->setVisible(showWatchOnly);      // show spendable label (only when watch-only is active)
    ui->labelWatchonly->setVisible(showWatchOnly);      // show watch-only label
    ui->lineWatchBalance->setVisible(showWatchOnly);    // show watch-only balance separator line
    ui->labelWatchAvailable->setVisible(showWatchOnly); // show watch-only available balance
    ui->labelWatchPending->setVisible(showWatchOnly);   // show watch-only pending balance
    ui->labelWatchTotal->setVisible(showWatchOnly);     // show watch-only total balance

    if (!showWatchOnly)
        ui->labelWatchImmature->hide();
}

void OverviewPage::setClientModel(ClientModel *model)
{
    this->clientModel = model;
    if (model) {
        // Show warning, for example if this is a prerelease version
        connect(model, &ClientModel::alertsChanged, this, &OverviewPage::updateAlerts);
        updateAlerts(model->getStatusBarWarnings());

        connect(model->getOptionsModel(), &OptionsModel::useEmbeddedMonospacedFontChanged, this, &OverviewPage::setMonospacedFont);
        setMonospacedFont(model->getOptionsModel()->getUseEmbeddedMonospacedFont());
    }
}

void OverviewPage::unbindWalletModel()
{
    // Nothing the previous model sends reaches the page any more: not its
    // balances, not its watch-only changes, and not its destruction, which
    // would otherwise stop the status timer of the model bound after it.
    for (const QMetaObject::Connection& conn : m_wallet_connections) {
        disconnect(conn);
    }
    m_wallet_connections.clear();
    if (m_seq_status_timer) m_seq_status_timer->stop();

    // The recent-activity list lets go of the previous wallet's history: the
    // list first, then the filter, then the join that holds the history.
    if (ui->listTransactions->model()) ui->listTransactions->setModel(nullptr);
    if (filter) filter->setSourceModel(nullptr);
    filter.reset();
    delete m_recent_join.data();
    if (m_parent_tx_model) m_parent_tx_model->setWalletModel(nullptr);

    // Nothing read for the previous wallet is shown for another: its balances,
    // its Bitcoin figures, and the answer of a scan of it still running, which
    // is dropped when it lands.
    ++m_wallet_epoch;
    m_balances = interfaces::WalletBalances{};
    m_balances.balance[::policyAsset] = -1;
    m_asset_sig.clear();
    if (m_asset_table) m_asset_table->setRowCount(0);
    if (m_total_value) {
        m_total_value->clear();
        m_total_value->setVisible(false);
    }
    m_btc_scan_inflight = false;
    m_parent_watch_touches = 0;
    m_btc_touches_applied = UINT64_MAX;
    m_btc_refresh_tick = 0;
    m_btc_amount = -1;
    m_btc_addresses = 0;
    m_btc_parent_height = 0;
    m_btc_utxos.clear();
    if (m_btc_label) {
        m_btc_label->setText(tr("Bitcoin (testnet4): loading..."));
        m_btc_label->setVisible(true);
    }
}

void OverviewPage::setWalletModel(WalletModel *model)
{
    unbindWalletModel();
    this->walletModel = model;
    // The wallet's history is handed to the list below only while it exists.
    TransactionTableModel* const ttm = model ? model->getTransactionTableModel() : nullptr;
    if (model && model->getOptionsModel() && ttm && m_parent_tx_model)
    {
        m_parent_tx_model->setWalletModel(model);

        // Set up the recent-activity list over the ONE history: wallet rows and
        // native-Bitcoin rows concatenated, date-sorted, newest five.
        auto* merged = new QConcatenateTablesProxyModel(this);
        m_recent_join = merged;
        merged->addSourceModel(ttm);
        merged->addSourceModel(m_parent_tx_model);
        // Qt 5's QConcatenateTablesProxyModel does not detach a destroyed source
        // model: the wallet's history leaves the list when the wallet's model
        // begins its teardown (shutdown deletes it before this page), before Qt
        // deletes the table model, its child.
        m_wallet_connections.push_back(connect(model, &QObject::destroyed, merged, [merged, ttm] {
            merged->removeSourceModel(ttm);
        }));
        filter.reset(new TransactionFilterProxy());
        filter->setSourceModel(merged);
        filter->setLimit(NUM_ITEMS);
        filter->setDynamicSortFilter(true);
        filter->setSortRole(Qt::EditRole);
        filter->setShowInactive(false);
        filter->sort(TransactionTableModel::Date, Qt::DescendingOrder);

        ui->listTransactions->setModel(filter.get());
        ui->listTransactions->setModelColumn(TransactionTableModel::ToAddress);

        // Keep up to date with wallet
        interfaces::Wallet& wallet = model->wallet();
        interfaces::WalletBalances balances = wallet.getBalances();
        setBalance(balances);
        m_wallet_connections.push_back(connect(model, &WalletModel::balanceChanged, this, &OverviewPage::setBalance));

        m_wallet_connections.push_back(connect(model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &OverviewPage::updateDisplayUnit));
        m_wallet_connections.push_back(connect(model->getOptionsModel(), &OptionsModel::referenceCurrencyChanged, this, &OverviewPage::updateDisplayUnit));

        updateWatchOnlyLabels(wallet.haveWatchOnly() && !model->wallet().privateKeysDisabled());
        m_wallet_connections.push_back(connect(model, &WalletModel::notifyWatchonlyChanged, this, [this](bool showWatchOnly) {
            if (!walletModel) return;
            updateWatchOnlyLabels(showWatchOnly && !walletModel->wallet().privateKeysDisabled());
        }));
    }

    // update the display unit, to not use the default ("BTC")
    updateDisplayUnit();

    // Kick off the Sequentia network-status panel (anchor + staking)
    if (m_seq_status_timer && walletModel) {
        updateSeqStatus();
        m_seq_status_timer->start();
        // It reads the model: it stops when the model goes.
        m_wallet_connections.push_back(connect(model, &QObject::destroyed, m_seq_status_timer, &QTimer::stop));
        refreshBtcBalance(); // auto-load the dual (tBTC) balance; no manual button
    }
}

void OverviewPage::updateSeqStatus()
{
    if (!walletModel) return;
    interfaces::Node& node = walletModel->node();

    // Asset names (registry) and reference prices arrive from the node's feeds a few seconds
    // after startup, and prices refresh periodically thereafter. The balances table is otherwise
    // only rebuilt on a wallet balanceChanged, so without this it would keep showing raw asset
    // ids and blank values until the next wallet event. Rebuild only when the rendered content
    // would actually change, so the steady state doesn't flicker every tick.
    if (m_asset_table && m_balances.balance[::policyAsset] != -1) {
        const QString refCur = walletModel->getOptionsModel()->getReferenceCurrency();
        if (assetTableSignature(m_balances, refCur) != m_asset_sig) setBalance(m_balances);
    }

    // Re-read the parent-chain (tBTC) balance when there is a REASON to, not on a
    // clock. Each reading costs a full scantxoutset -- 18.8 s over 14.2 million
    // outputs on testnet4, minutes on a mainnet-sized set -- so doing it every
    // minute forever spent most of that work confirming nothing had changed. The
    // node walks each new parent block anyway (for PoS checkpoints) and now counts
    // the ones that pay or spend something of ours; that count is the reason.
    //
    // Two guards around it: no more than one attempt a minute even when there is a
    // reason (a failed scan must not turn into a retry storm), and one scan every
    // ~30 minutes regardless, which covers the cases the count cannot see -- the
    // node not walking blocks at all, a wallet with more UTXOs than the watch list
    // holds, or a fresh start before the first scan taught the node what to watch.
    ++m_btc_refresh_tick;
    const bool never_read = (m_btc_touches_applied == UINT64_MAX);
    const bool something_moved = (m_parent_watch_touches != m_btc_touches_applied);
    const bool minute_gate = (m_btc_refresh_tick % 8 == 1);
    const bool safety_net = (m_btc_refresh_tick % 225 == 1); // ~30 min at 8s a tick
    // A move we have been TOLD about is answered at the next tick. The once-a-minute
    // gate exists so a failing read does not become a retry storm; applying it to a
    // real event made the user wait up to a minute to see their own send appear,
    // while Bitcoin Core -- which holds the transaction itself -- showed it at once.
    if (something_moved || never_read) {
        if (something_moved || minute_gate) refreshBtcBalance();
    } else if (safety_net) {
        refreshBtcBalance();
    }
    // While that scan runs -- seconds on testnet4, minutes on a mainnet-sized
    // UTXO set -- say how far it has got. A wallet that shows nothing for two
    // minutes looks broken; one that counts up looks busy, which it is.
    else if (m_btc_scan_inflight) updateBtcScanProgress();

    // Bitcoin anchor status (node RPC)
    if (m_anchor_label) {
        try {
            UniValue r = node.executeRpc("getanchorstatus", UniValue(UniValue::VARR), std::string());
            if (r.isObject()) {
                // Rides along on a call this page already makes every tick, so
                // knowing whether the Bitcoin balance moved costs nothing at all.
                if (r.exists("parentwatchtouches") && r["parentwatchtouches"].isNum()) {
                    m_parent_watch_touches = (uint64_t)r["parentwatchtouches"].get_int64();
                }
                const int tip = r.exists("tipheight") ? r["tipheight"].get_int() : -1;
                const int anc = r.exists("anchorheight") ? r["anchorheight"].get_int() : -1;
                const QString st = r.exists("anchorstatus") ? QString::fromStdString(r["anchorstatus"].get_str()) : tr("unknown");
                const bool ok = (st == QLatin1String("ok"));
                // Only the ANCHOR verdict carries a colour. The heights beside it
                // are facts this node knows for certain from its own chain, and
                // painting them red says they are suspect when they are not — the
                // warning has to point at the one thing that is actually in doubt.
                // "not_validated" is also not a fault to shout about: it is what a
                // node that deliberately does not follow Bitcoin reports, so it
                // gets its reason instead of a bare internal token.
                const bool delegated = (st == QLatin1String("not_validated"));
                const QString verdict = ok       ? tr("OK")
                                      : delegated ? tr("not following Bitcoin - trusting peers")
                                                  : st;
                const QString colour = ok ? QStringLiteral("#3ecf7a") : QStringLiteral("#ff6b6b");
                m_anchor_label->setText(
                    QStringLiteral("<span style='color:%1;'>%2</span>%3")
                        .arg(colour,
                             tr("Bitcoin anchor: %1").arg(verdict).toHtmlEscaped(),
                             tr("  -  Sequentia height %2, anchored to testnet4 block %3")
                                 .arg(tip).arg(anc).toHtmlEscaped()));
                m_anchor_label->setTextFormat(Qt::RichText);
                m_anchor_label->setStyleSheet(QString());
            } else {
                m_anchor_label->setText(tr("Bitcoin anchor: unavailable"));
            }
        } catch (const UniValue&) {
            m_anchor_label->setText(tr("Bitcoin anchor: unavailable"));
        } catch (const std::exception&) {
            m_anchor_label->setText(tr("Bitcoin anchor: unavailable"));
        }
    }

    // Staking / committee size + this node's producer status (from its own config)
    if (m_staking_label) {
        int n = -1;
        try {
            UniValue r = node.executeRpc("getstakerinfo", UniValue(UniValue::VARR), std::string());
            if (r.isObject()) n = (int)r.getKeys().size();
        } catch (const UniValue&) {
        } catch (const std::exception&) {}
        const bool producer = gArgs.GetBoolArg("-posproducer", false) && !gArgs.GetArgs("-posproducerkey").empty();
        // Production is a NODE property (one producer in the process), but its
        // signing key belongs to a wallet, and a reader on another wallet's page
        // should not be left thinking THAT wallet produces. Say whose key it is.
        bool producing_wallet = false;
        if (producer && walletModel) {
            for (const std::string& wif : gArgs.GetArgs("-posproducerkey")) {
                const CKey key = DecodeSecret(wif);
                if (!key.IsValid()) continue;
                const CKeyID keyid = key.GetPubKey().GetID();
                if (walletModel->wallet().isSpendable(PKHash(keyid)) ||
                    walletModel->wallet().isSpendable(WitnessV0KeyHash(keyid))) {
                    producing_wallet = true;
                    break;
                }
            }
        }
        // n is the number of *registered* stakers (the full registry), which is
        // distinct from and may exceed the per-block committee cap; label it as such.
        const QString registered = (n >= 0) ? tr("%1 block-signing key(s)").arg(n) : tr("staker count unavailable");
        const QString role = !producer ? tr("this node observes (does not produce)")
                           : producing_wallet ? tr("this node produces blocks with this wallet's key")
                                              : tr("this node produces blocks (another wallet's key)");
        m_staking_label->setText(tr("Staking: %1; %2").arg(registered, role));
    }

    // Finality + long-range-fork (checkpoint) status. No finalized checkpoint
    // means the chain still follows Bitcoin reorgs to any depth (the core
    // real-time-anchoring invariant); a non-empty conflicts set is a loud alarm.
    if (m_finality_label) {
        try {
            UniValue r = node.executeRpc("getcheckpointinfo", UniValue(UniValue::VARR), std::string());
            if (r.isObject()) {
                const int fin = r.exists("finalized_height") ? r["finalized_height"].get_int() : -1;
                const int depth = r.exists("depth") ? r["depth"].get_int() : 0;
                const size_t nconf = (r.exists("conflicts") && r["conflicts"].isArray()) ? r["conflicts"].size() : 0;
                const size_t nunverified = (r.exists("unverified") && r["unverified"].isArray()) ? r["unverified"].size() : 0;
                if (nconf > 0) {
                    // A genuine alarm: a checkpoint on Bitcoin names a valid
                    // block that is not on this node's chain.
                    m_finality_label->setText(tr("WARNING - CHECKPOINT CONFLICT: %1 checkpoint(s) on Bitcoin name a valid block of another branch. "
                                                 "A long-range fork may be in progress; do not rely on finality.").arg((int)nconf));
                    m_finality_label->setStyleSheet("QLabel{padding:6px;border-radius:4px;background:rgba(255,90,90,0.12);color:#ff6b6b;font-weight:bold;}");
                    m_finality_label->setVisible(true);
                } else if (fin >= 0 || nunverified > 0) {
                    QStringList lines;
                    // Something positive to report: a checkpoint is buried and final.
                    if (fin >= 0) lines << tr("Finalized up to Sequentia height %1 - a checkpoint is written on Bitcoin, buried %2 blocks deep.").arg(fin).arg(depth);
                    // Anyone can write an invented one, so this is no alarm.
                    if (nunverified > 0) lines << tr("%1 checkpoint(s) on Bitcoin name a block this node does not know. Anyone can write one.").arg((int)nunverified);
                    m_finality_label->setText(lines.join("\n"));
                    m_finality_label->setStyleSheet(fin >= 0 ? "color:#3ecf7a;" : "");
                    m_finality_label->setVisible(true);
                } else {
                    // No checkpoint yet is the ordinary state of real-time anchoring,
                    // not a problem, so say nothing rather than raise a yellow flag
                    // that reads as "your blocks are not final".
                    m_finality_label->setVisible(false);
                }
            } else {
                m_finality_label->setVisible(false);
            }
        } catch (const UniValue&) {
            m_finality_label->setVisible(false);
        } catch (const std::exception&) {
            m_finality_label->setVisible(false);
        }
    }
}

namespace {
//! Does this parent-chain error mean "we are simply not talking to Bitcoin"?
//! Those are states a user can be in ON PURPOSE - a node started without
//! following Bitcoin, or Bitcoin Core not running yet - so they must not be
//! surfaced as a fault with troubleshooting advice attached.
bool ParentChainUnreachable(const std::string& err)
{
    static const char* kMarkers[] = {
        "couldn't connect to server",
        "parent chain unreachable",
        "Connection refused",
        "timeout reached",
        "EOF reached",
    };
    for (const char* m : kMarkers) {
        if (err.find(m) != std::string::npos) return true;
    }
    return false;
}
} // namespace

void OverviewPage::updateBtcScanProgress()
{
    if (!walletModel || !m_btc_label) return;
    const std::string uri = "/wallet/" + walletModel->getWalletName().toStdString();
    interfaces::Node* nodePtr = &walletModel->node();
    QPointer<OverviewPage> self(this);
    const uint64_t epoch = m_wallet_epoch;
    // Off the GUI thread like the scan itself: asking bitcoind anything can block
    // for as long as its HTTP timeout when it is busy or gone, and a frozen window
    // is worse than a stale percentage.
    std::thread([self, epoch, nodePtr, uri]() {
        int pct = -1;
        try {
            UniValue r = nodePtr->executeRpc("getbtcscanprogress", UniValue(UniValue::VARR), uri);
            if (r.isObject() && r.exists("scanning") && r["scanning"].get_bool() &&
                r.exists("progress") && r["progress"].isNum()) {
                pct = r["progress"].get_int();
            }
        } catch (...) {
            // No progress to show is not an error worth reporting: the scan result
            // itself will say what happened.
        }
        QMetaObject::invokeMethod(qApp, [self, epoch, pct]() {
            if (!self || self->m_wallet_epoch != epoch || !self->m_btc_label || pct < 0) return;
            // Only while our own scan is the one running, so a percentage from
            // somebody else's scan never overwrites a balance we already show.
            if (!self->m_btc_scan_inflight) return;
            self->m_btc_label->setText(tr("Bitcoin (testnet4): reading the parent chain... %1%").arg(pct));
            self->m_btc_label->setVisible(true);
        });
    }).detach();
}

void OverviewPage::refreshBtcBalance()
{
    if (!walletModel || !m_btc_label) return;
    // The parent-chain scantxoutset is slow (a few seconds); never run two at once.
    if (m_btc_scan_inflight) return;
    m_btc_scan_inflight = true;
    if (m_btc_label->text() == tr("Bitcoin (testnet4): loading...")) {
        m_btc_label->setText(tr("Bitcoin (testnet4): scanning the parent chain..."));
    }
    const std::string uri = "/wallet/" + walletModel->getWalletName().toStdString();
    interfaces::Node* nodePtr = &walletModel->node();
    QPointer<OverviewPage> self(this);
    const uint64_t epoch = m_wallet_epoch;
    // Run the (slow) parent-chain scantxoutset off the GUI thread, then post the
    // result back to the GUI thread. Avoids freezing the UI; no extra Qt module.
    std::thread([self, epoch, nodePtr, uri]() {
        bool ok = false;
        bool stale = false;
        QString text;
        CAmount amount = -1;
        int naddr = 0;
        int parent_height = 0;
        QList<GUIUtil::ParentChainUtxo> utxos;
        try {
            UniValue r = nodePtr->executeRpc("getbtcbalance", UniValue(UniValue::VARR), uri);
            if (r.isObject()) {
                stale = r.exists("stale") && r["stale"].isBool() && r["stale"].get_bool();
                const std::string e = r.exists("error") ? r["error"].getValStr() : std::string();
                if (!e.empty()) {
                    // Not reaching Bitcoin is an ordinary, often DELIBERATE state
                    // (a node started without following Bitcoin), not a fault to
                    // report. Passing the raw exception through put a plumbing
                    // error and its troubleshooting advice — "couldn't connect to
                    // server: EOF reached (code 1) (make sure server is running
                    // ...)" — in front of a user who had just chosen this on
                    // purpose. Say what it means for the balance instead; the
                    // technical detail stays in debug.log.
                    text = ParentChainUnreachable(e)
                        ? tr("Bitcoin (testnet4): balance unavailable — not connected to Bitcoin Core")
                        : QStringLiteral("Bitcoin (testnet4): ") + QString::fromStdString(e);
                } else {
                    ok = true;
                    const std::string amt = r.exists("btc") ? r["btc"].getValStr() : std::string("0");
                    int64_t parsed = 0;
                    amount = ParseFixedPoint(amt, 8, &parsed) ? parsed : 0;
                    naddr = r.exists("addresses") ? r["addresses"].get_int() : 0;
                    parent_height = (r.exists("parent_height") && r["parent_height"].isNum()) ? r["parent_height"].get_int() : 0;
                    if (r.exists("utxos") && r["utxos"].isArray()) {
                        for (size_t i = 0; i < r["utxos"].size(); ++i) {
                            const UniValue& u = r["utxos"][i];
                            if (!u.isObject()) continue;
                            GUIUtil::ParentChainUtxo x;
                            if (u.exists("txid")) x.txid = QString::fromStdString(u["txid"].getValStr());
                            if (u.exists("vout") && u["vout"].isNum()) x.vout = u["vout"].get_int();
                            if (u.exists("btc")) x.amount = QString::fromStdString(u["btc"].getValStr());
                            if (u.exists("height") && u["height"].isNum()) x.height = u["height"].get_int();
                            if (u.exists("confirmations") && u["confirmations"].isNum()) x.confirmations = u["confirmations"].get_int();
                            if (u.exists("time") && u["time"].isNum()) x.time = u["time"].get_int64();
                            if (u.exists("address")) x.address = QString::fromStdString(u["address"].getValStr());
                            utxos.append(x);
                        }
                    }
                }
            } else {
                text = QStringLiteral("Bitcoin (testnet4): unexpected response");
            }
        } catch (const UniValue&) {
            text = QStringLiteral("Bitcoin (testnet4): query failed");
        } catch (const std::exception& ex) {
            text = QStringLiteral("Bitcoin (testnet4): ") + QString::fromStdString(ex.what());
        } catch (...) {
            text = QStringLiteral("Bitcoin (testnet4): query failed");
        }
        QMetaObject::invokeMethod(qApp, [self, epoch, ok, stale, text, amount, naddr, parent_height, utxos]() {
            // The answer for a model bound before the current one is dropped:
            // its figures are another wallet's, and the scan in flight now is
            // the current model's.
            if (self && self->m_wallet_epoch == epoch) {
                self->m_btc_scan_inflight = false;
                self->onBtcScanResult(ok, text, amount, naddr, parent_height, utxos);
                // The figures stand, but they are dated: say so without hiding them.
                if (stale && self->m_btc_label) {
                    self->m_btc_label->setText(tr("Bitcoin (testnet4): last known at parent block %1 -- Bitcoin Core is not answering").arg(parent_height));
                    self->m_btc_label->setVisible(true);
                }
            }
        });
    }).detach();
}

void OverviewPage::onBtcScanResult(bool ok, const QString& error_text, CAmount amount, int naddr,
                                   int parent_height, const QList<GUIUtil::ParentChainUtxo>& utxos)
{
    const CAmount shown_before = m_btc_amount;
    if (ok) {
        m_btc_amount = amount;
        m_btc_addresses = naddr;
        // What is on screen now answers for every block the node has walked so far.
        // Recorded only on success: a failed read still owes an answer, and must
        // stay due rather than wait for the safety net.
        m_btc_touches_applied = m_parent_watch_touches;
        // The balance now has a table row (and the headline) to live in; the status
        // line would only repeat it, so it stays for the states that have no row.
        if (m_btc_label) m_btc_label->setVisible(false);
    } else {
        // Unreachable: drop the row rather than keep quoting a number the node can no
        // longer stand behind, and let the status line say why there is no row.
        m_btc_amount = -1;
        m_btc_addresses = 0;
        if (m_btc_label) {
            m_btc_label->setText(error_text);
            m_btc_label->setVisible(true);
        }
    }
    if (m_btc_amount != shown_before && m_balances.balance[::policyAsset] != -1) {
        setBalance(m_balances); // rebuilds the table and the headline with the new tBTC state
    }
    m_btc_parent_height = parent_height;
    m_btc_utxos = utxos;
    if (m_parent_tx_model) m_parent_tx_model->refresh(m_btc_utxos, m_btc_parent_height);
    Q_EMIT btcUtxosChanged(m_btc_utxos, m_btc_parent_height);
}

void OverviewPage::changeEvent(QEvent* e)
{
    if (e->type() == QEvent::PaletteChange) {
        QIcon icon = m_platform_style->SingleColorIcon(QStringLiteral(":/icons/warning"));
        ui->labelTransactionsStatus->setIcon(icon);
        ui->labelWalletStatus->setIcon(icon);
    }

    QWidget::changeEvent(e);
}

void OverviewPage::updateDisplayUnit()
{
    if(walletModel && walletModel->getOptionsModel())
    {
        if (m_balances.balance[::policyAsset] != -1) {
            setBalance(m_balances);
        }

        // Update txdelegate->unit with the current unit
        txdelegate->unit = walletModel->getOptionsModel()->getDisplayUnit();

        ui->listTransactions->update();
    }
}

void OverviewPage::updateAlerts(const QString &warnings)
{
    this->ui->labelAlerts->setVisible(!warnings.isEmpty());
    this->ui->labelAlerts->setText(warnings);
}

void OverviewPage::showOutOfSyncWarning(bool fShow)
{
    ui->labelWalletStatus->setVisible(fShow);
    ui->labelTransactionsStatus->setVisible(fShow);
}

void OverviewPage::setMonospacedFont(bool use_embedded_font)
{
    QFont f = GUIUtil::fixedPitchFont(use_embedded_font);
    f.setWeight(QFont::Bold);
    ui->labelBalance->setFont(f);
    ui->labelUnconfirmed->setFont(f);
    ui->labelImmature->setFont(f);
    ui->labelTotal->setFont(f);
    ui->labelWatchAvailable->setFont(f);
    ui->labelWatchPending->setFont(f);
    ui->labelWatchImmature->setFont(f);
    ui->labelWatchTotal->setFont(f);
}
