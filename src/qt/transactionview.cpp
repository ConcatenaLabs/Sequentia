// Copyright (c) 2011-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/transactionview.h>

#include <qt/parentchaintxmodel.h>

#include <QConcatenateTablesProxyModel>

#include <qt/addresstablemodel.h>
#include <qt/bitcoinunits.h>
#include <qt/childpaysdialog.h>
#include <qt/csvmodelwriter.h>
#include <qt/editaddressdialog.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <qt/replacetxdialog.h>
#include <qt/transactiondescdialog.h>
#include <qt/transactionfilterproxy.h>
#include <qt/transactionrecord.h>
#include <qt/transactiontablemodel.h>
#include <qt/walletmodel.h>

#include <node/ui_interface.h>

#include <chrono>
#include <optional>

#include <QAbstractItemView>
#include <QApplication>
#include <QComboBox>
#include <QDateTime>
#include <QDateTimeEdit>
#include <QDesktopServices>
#include <QDoubleValidator>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPoint>
#include <QScrollBar>
#include <QSettings>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QTreeView>
#include <QUrl>
#include <QVBoxLayout>

TransactionView::TransactionView(const PlatformStyle *platformStyle, QWidget *parent)
    : QWidget(parent), m_platform_style{platformStyle}
{
    // Build filter row
    setContentsMargins(0,0,0,0);

    QHBoxLayout *hlayout = new QHBoxLayout();
    hlayout->setContentsMargins(0,0,0,0);

    if (platformStyle->getUseExtraSpacing()) {
        hlayout->setSpacing(5);
        hlayout->addSpacing(26);
    } else {
        hlayout->setSpacing(0);
        hlayout->addSpacing(23);
    }

    watchOnlyWidget = new QComboBox(this);
    watchOnlyWidget->setFixedWidth(24);
    watchOnlyWidget->addItem("", TransactionFilterProxy::WatchOnlyFilter_All);
    watchOnlyWidget->addItem(platformStyle->SingleColorIcon(":/icons/eye_plus"), "", TransactionFilterProxy::WatchOnlyFilter_Yes);
    watchOnlyWidget->addItem(platformStyle->SingleColorIcon(":/icons/eye_minus"), "", TransactionFilterProxy::WatchOnlyFilter_No);
    hlayout->addWidget(watchOnlyWidget);

    dateWidget = new QComboBox(this);
    if (platformStyle->getUseExtraSpacing()) {
        dateWidget->setFixedWidth(121);
    } else {
        dateWidget->setFixedWidth(120);
    }
    dateWidget->addItem(tr("All"), All);
    dateWidget->addItem(tr("Today"), Today);
    dateWidget->addItem(tr("This week"), ThisWeek);
    dateWidget->addItem(tr("This month"), ThisMonth);
    dateWidget->addItem(tr("Last month"), LastMonth);
    dateWidget->addItem(tr("This year"), ThisYear);
    dateWidget->addItem(tr("Range…"), Range);
    hlayout->addWidget(dateWidget);

    typeWidget = new QComboBox(this);
    if (platformStyle->getUseExtraSpacing()) {
        typeWidget->setFixedWidth(121);
    } else {
        typeWidget->setFixedWidth(120);
    }

    typeWidget->addItem(tr("All"), TransactionFilterProxy::ALL_TYPES);
    typeWidget->addItem(tr("Received"), TransactionFilterProxy::TYPE(TransactionRecord::RecvWithAddress) |
                                        TransactionFilterProxy::TYPE(TransactionRecord::RecvFromOther));
    typeWidget->addItem(tr("Sent"), TransactionFilterProxy::TYPE(TransactionRecord::SendToAddress) |
                                  TransactionFilterProxy::TYPE(TransactionRecord::SendToOther));
    typeWidget->addItem(tr("Staking"), TransactionFilterProxy::TYPE(TransactionRecord::Staking));
    typeWidget->addItem(tr("Unstake"), TransactionFilterProxy::TYPE(TransactionRecord::Unstake) |
                                       TransactionFilterProxy::TYPE(TransactionRecord::Unbonding));
    typeWidget->addItem(tr("Block reward"), TransactionFilterProxy::TYPE(TransactionRecord::Generated));
    typeWidget->addItem(tr("Fee"), TransactionFilterProxy::TYPE(TransactionRecord::Fee));
    typeWidget->addItem(tr("Issuance"), TransactionFilterProxy::TYPE(TransactionRecord::IssuedAsset));
    typeWidget->addItem(tr("Other"), TransactionFilterProxy::TYPE(TransactionRecord::Other));

    hlayout->addWidget(typeWidget);

    // SEQUENTIA: filter by token/asset. Fees can be paid in any asset, so this
    // combines with the type filter (e.g. token tSEQ + type Fee = tSEQ spent on
    // fees). Populated from the wallet's transactions once a model is set.
    assetWidget = new QComboBox(this);
    if (platformStyle->getUseExtraSpacing()) {
        assetWidget->setFixedWidth(121);
    } else {
        assetWidget->setFixedWidth(120);
    }
    assetWidget->addItem(tr("All tokens"), QString());
    hlayout->addWidget(assetWidget);

    search_widget = new QLineEdit(this);
    search_widget->setPlaceholderText(tr("Enter address, transaction id, or label to search"));
    hlayout->addWidget(search_widget);

    amountWidget = new QLineEdit(this);
    amountWidget->setPlaceholderText(tr("Min amount"));
    if (platformStyle->getUseExtraSpacing()) {
        amountWidget->setFixedWidth(97);
    } else {
        amountWidget->setFixedWidth(100);
    }
    QDoubleValidator *amountValidator = new QDoubleValidator(0, 1e20, 8, this);
    QLocale amountLocale(QLocale::C);
    amountLocale.setNumberOptions(QLocale::RejectGroupSeparator);
    amountValidator->setLocale(amountLocale);
    amountWidget->setValidator(amountValidator);
    hlayout->addWidget(amountWidget);

    // Delay before filtering transactions
    static constexpr auto input_filter_delay{200ms};

    QTimer* amount_typing_delay = new QTimer(this);
    amount_typing_delay->setSingleShot(true);
    amount_typing_delay->setInterval(input_filter_delay);

    QTimer* prefix_typing_delay = new QTimer(this);
    prefix_typing_delay->setSingleShot(true);
    prefix_typing_delay->setInterval(input_filter_delay);

    QVBoxLayout *vlayout = new QVBoxLayout(this);
    vlayout->setContentsMargins(0,0,0,0);
    vlayout->setSpacing(0);

    transactionView = new QTreeView(this);
    transactionView->setObjectName("transactionView");
    vlayout->addLayout(hlayout);
    vlayout->addWidget(createDateRangeWidget());
    vlayout->addWidget(transactionView);
    vlayout->setSpacing(0);
    int width = transactionView->verticalScrollBar()->sizeHint().width();
    // Cover scroll bar width with spacing
    if (platformStyle->getUseExtraSpacing()) {
        hlayout->addSpacing(width+2);
    } else {
        hlayout->addSpacing(width);
    }
    transactionView->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOn);
    transactionView->setTabKeyNavigation(false);
    transactionView->setContextMenuPolicy(Qt::CustomContextMenu);
    transactionView->installEventFilter(this);
    transactionView->setAlternatingRowColors(true);
    transactionView->setSelectionBehavior(QAbstractItemView::SelectRows);
    transactionView->setSelectionMode(QAbstractItemView::ExtendedSelection);
    transactionView->setSortingEnabled(true);
    // Fees hang as child rows under the payment they paid for: show the
    // expand/collapse handle, and keep double-click for the details dialog
    // rather than letting it toggle the branch.
    transactionView->setRootIsDecorated(true);
    transactionView->setExpandsOnDoubleClick(false);
    transactionView->setUniformRowHeights(true);

    // Draw a divider between header sections so it is obvious where to click and
    // drag to resize a column -- without it, adjacent headers blend together and
    // the resize grip is invisible. The handle sits on that line.
    transactionView->header()->setStyleSheet(
        "QHeaderView::section { border-right: 1px solid palette(mid); padding: 2px 6px; }");
    transactionView->header()->setSectionsClickable(true);

    // Header geometry is set up in setModel(), not here: see setupHeader().

    contextMenu = new QMenu(this);
    contextMenu->setObjectName("contextMenu");
    // The fee actions below are unfamiliar to most users; show their tooltips
    // when hovering the menu entries so each one explains itself in place.
    contextMenu->setToolTipsVisible(true);
    copyAddressAction = contextMenu->addAction(tr("&Copy address"), this, &TransactionView::copyAddress);
    copyLabelAction = contextMenu->addAction(tr("Copy &label"), this, &TransactionView::copyLabel);
    contextMenu->addAction(tr("Copy &amount"), this, &TransactionView::copyAmount);
    contextMenu->addAction(tr("Copy transaction &ID"), this, &TransactionView::copyTxID);
    contextMenu->addAction(tr("Copy &raw transaction"), this, &TransactionView::copyTxHex);
    contextMenu->addAction(tr("Copy full transaction &details"), this, &TransactionView::copyTxPlainText);
    contextMenu->addAction(tr("&Show transaction details"), this, &TransactionView::showDetails);
    contextMenu->addSeparator();
    // Tooltips are wrapped in a fixed-width rich-text block: Qt word-wraps a
    // tooltip only when it is rich text, so a plain string renders as one
    // unreadable long line. The bracketed abbreviations (RBF, CPFP) are the
    // Bitcoin terms an experienced user already knows this behaviour by.
    auto boxTip = [](const QString& body) { return QStringLiteral("<qt><div style='width:260px'>%1</div></qt>").arg(body); };

    bumpFeeAction = contextMenu->addAction(tr("Increase transaction &fee (RBF)"));
    GUIUtil::ExceptionSafeConnect(bumpFeeAction, &QAction::triggered, this, &TransactionView::bumpFee);
    bumpFeeAction->setObjectName("bumpFeeAction");
    bumpFeeAction->setToolTip(boxTip(tr("<b>Replace-by-fee.</b> Re-send this payment with a better fee so a block "
                                 "producer picks it up sooner. Recipient and amount stay the same; you can also "
                                 "switch the fee to a different asset — the cure when producers don't value the "
                                 "original one. For payments you sent that are still unconfirmed.")));
    // Kept so the tooltip can be swapped for the refusal reason when the entry is
    // disabled, and swapped back when it is not.
    bumpFeeAction->setProperty("defaultToolTip", bumpFeeAction->toolTip());
    speedUpAction = contextMenu->addAction(tr("&Speed up (pay child fee, CPFP)"));
    GUIUtil::ExceptionSafeConnect(speedUpAction, &QAction::triggered, this, &TransactionView::speedUp);
    speedUpAction->setObjectName("speedUpAction");
    speedUpAction->setToolTip(boxTip(tr("<b>Child pays for parent.</b> Make a small extra transaction with a generous "
                                 "fee that spends this one, so a producer takes both together. Use it to hurry a "
                                 "payment you received that is stuck unconfirmed.")));
    replaceAction = contextMenu->addAction(tr("&Replace transaction… (RBF)"));
    GUIUtil::ExceptionSafeConnect(replaceAction, &QAction::triggered, this, &TransactionView::replace);
    replaceAction->setObjectName("replaceAction");
    replaceAction->setToolTip(boxTip(tr("<b>Replace-by-fee.</b> Replace this unconfirmed payment with a different one — "
                                 "you can change the recipient, the amount or the fee. Only while it is unconfirmed.")));
    abandonAction = contextMenu->addAction(tr("A&bandon transaction"), this, &TransactionView::abandonTx);
    abandonAction->setToolTip(boxTip(tr("Give up on this unconfirmed payment and unlock the funds it was using, so you "
                                 "can spend them again. Use it when a payment has been stuck for a long time "
                                 "and you no longer want it to go through.")));
    contextMenu->addAction(tr("&Edit address label"), this, &TransactionView::editLabel);

    connect(dateWidget, qOverload<int>(&QComboBox::activated), this, &TransactionView::chooseDate);
    connect(typeWidget, qOverload<int>(&QComboBox::activated), this, &TransactionView::chooseType);
    connect(assetWidget, qOverload<int>(&QComboBox::activated), this, &TransactionView::chooseAsset);
    connect(watchOnlyWidget, qOverload<int>(&QComboBox::activated), this, &TransactionView::chooseWatchonly);
    connect(amountWidget, &QLineEdit::textChanged, amount_typing_delay, qOverload<>(&QTimer::start));
    connect(amount_typing_delay, &QTimer::timeout, this, &TransactionView::changedAmount);
    connect(search_widget, &QLineEdit::textChanged, prefix_typing_delay, qOverload<>(&QTimer::start));
    connect(prefix_typing_delay, &QTimer::timeout, this, &TransactionView::changedSearch);

    connect(transactionView, &QTreeView::doubleClicked, this, &TransactionView::doubleClicked);
    connect(transactionView, &QTreeView::customContextMenuRequested, this, &TransactionView::contextualMenu);

    // Double-clicking on a transaction on the transaction history page shows details
    connect(this, &TransactionView::doubleClicked, this, &TransactionView::showDetails);
    // Highlight transaction after fee bump
    connect(this, &TransactionView::bumpedFee, [this](const uint256& txid) {
      focusTransaction(txid);
    });

}

TransactionView::~TransactionView()
{
    QSettings settings;
    settings.setValue("TransactionViewHeaderStateV2", transactionView->header()->saveState());
}

void TransactionView::setParentChainModel(ParentChainTxModel* model)
{
    m_parent_chain_model = model;
}

void TransactionView::setupHeader()
{
    // Every call in here needs the view to HAVE columns, so it belongs after the
    // model is attached and not in the constructor. A header with no sections
    // silently drops resizeSection() -- which is why the default widths below
    // never once applied while this lived in the constructor -- and indexes out
    // of bounds on setSectionResizeMode(), which segfaults outright.
    QHeaderView* header = transactionView->header();
    header->setMinimumSectionSize(MINIMUM_COLUMN_WIDTH);

    // The key carries a version suffix on purpose. The saved state pins whatever
    // widths were in force when it was written, so changing a default width here
    // is invisible to every existing profile unless the key moves with it.
    QSettings settings;
    if (header->restoreState(settings.value("TransactionViewHeaderStateV2").toByteArray())) return;

    transactionView->setColumnWidth(TransactionTableModel::Status, STATUS_COLUMN_WIDTH);
    transactionView->setColumnWidth(TransactionTableModel::Watchonly, WATCHONLY_COLUMN_WIDTH);
    transactionView->setColumnWidth(TransactionTableModel::Date, DATE_COLUMN_WIDTH);
    transactionView->setColumnWidth(TransactionTableModel::Type, TYPE_COLUMN_WIDTH);
    transactionView->setColumnWidth(TransactionTableModel::ToAddress, ADDRESS_COLUMN_WIDTH);
    transactionView->setColumnWidth(TransactionTableModel::Amount, AMOUNT_MINIMUM_COLUMN_WIDTH);
    transactionView->setColumnWidth(TransactionTableModel::Value, VALUE_COLUMN_WIDTH);
    // Give the leftover width to the label/address, the only column whose content
    // is routinely too long for it. Stretching the LAST section instead parked
    // all the spare room between the amount and the value, where nothing needed
    // it, while addresses stayed elided.
    header->setStretchLastSection(false);
    header->setSectionResizeMode(TransactionTableModel::ToAddress, QHeaderView::Stretch);
}

void TransactionView::setModel(WalletModel *_model)
{
    for (const QMetaObject::Connection& conn : m_asset_timer_conns) {
        disconnect(conn);
    }
    m_asset_timer_conns.clear();
    if (m_asset_refresh) m_asset_refresh->stop();
    if (m_asset_name_refresh) m_asset_name_refresh->stop();

    this->model = _model;
    if(_model)
    {
        transactionProxyModel = new TransactionFilterProxy(this);
        // Native Bitcoin is part of the one history: the wallet's rows and the
        // parent-chain rows concatenate into a single source, and the date sort
        // interleaves them chronologically. No separate table, no separate mode.
        QAbstractItemModel* history_source = _model->getTransactionTableModel();
        if (m_parent_chain_model) {
            auto* merged = new QConcatenateTablesProxyModel(this);
            TransactionTableModel* ttm = _model->getTransactionTableModel();
            merged->addSourceModel(ttm);
            merged->addSourceModel(m_parent_chain_model);
            // Qt 5's QConcatenateTablesProxyModel does not detach a destroyed
            // source model; remove ttm when the wallet model begins teardown
            // (before Qt deletes its child TransactionTableModel).
            connect(_model, &QObject::destroyed, merged, [merged, ttm]() {
                merged->removeSourceModel(ttm);
            });
            history_source = merged;
        }
        transactionProxyModel->setSourceModel(history_source);
        transactionProxyModel->setDynamicSortFilter(true);
        transactionProxyModel->setSortCaseSensitivity(Qt::CaseInsensitive);
        transactionProxyModel->setFilterCaseSensitivity(Qt::CaseInsensitive);
        transactionProxyModel->setSortRole(Qt::EditRole);
        // Keep a fee child visible whenever it matches even if its parent payment
        // doesn't (e.g. filtering type=Fee, or a token that only appears as a fee).
        transactionProxyModel->setRecursiveFilteringEnabled(true);
        transactionView->setModel(transactionProxyModel);
        setupHeader();
        // After the header, so the restored sort indicator cannot outrank it:
        // newest first is what this list is for.
        transactionView->sortByColumn(TransactionTableModel::Date, Qt::DescendingOrder);
        // Show the nested fee sub-rows by default; the user can still collapse them.
        transactionView->expandAll();

        // Populate the token filter and keep it in sync as transactions arrive.
        // Coalesce bursts (e.g. a rescan inserting many rows) behind a short timer
        // so the O(n) rebuild runs once per batch, not once per inserted row.
        updateAssetFilterChoices();
        if (!m_asset_refresh) {
            m_asset_refresh = new QTimer(this);
            m_asset_refresh->setObjectName("assetRefreshTimer");
            m_asset_refresh->setSingleShot(true);
            m_asset_refresh->setInterval(300);
            connect(m_asset_refresh, &QTimer::timeout, this, &TransactionView::updateAssetFilterChoices);
        }
        m_asset_timer_conns.push_back(connect(_model->getTransactionTableModel(), &QAbstractItemModel::rowsInserted,
                m_asset_refresh, qOverload<>(&QTimer::start)));
        m_asset_timer_conns.push_back(connect(_model->getTransactionTableModel(), &QAbstractItemModel::modelReset,
                m_asset_refresh, qOverload<>(&QTimer::start)));
        // Asset tickers come from the registry, which the node fetches a few seconds
        // after startup and re-polls thereafter. The set of assets in the drop-down
        // only changes when rows arrive, but their *names* can change at any time —
        // and a wallet that receives nothing new would otherwise keep showing raw
        // hex ids for assets that do have a name. Re-resolve the labels on a timer;
        // this is a handful of map lookups, and touches the widget only when a name
        // actually changed.
        if (!m_asset_name_refresh) {
            m_asset_name_refresh = new QTimer(this);
            m_asset_name_refresh->setObjectName("assetNameRefreshTimer");
            m_asset_name_refresh->setInterval(3000);
            connect(m_asset_name_refresh, &QTimer::timeout, this, &TransactionView::refreshAssetFilterNames);
        }
        m_asset_name_refresh->start();
        // Neither timer outlives the model it reads.
        m_asset_timer_conns.push_back(connect(_model, &QObject::destroyed, m_asset_refresh, &QTimer::stop));
        m_asset_timer_conns.push_back(connect(_model, &QObject::destroyed, m_asset_name_refresh, &QTimer::stop));
        // Newly inserted payments carry their fee child nested; keep it expanded.
        connect(transactionProxyModel, &QAbstractItemModel::rowsInserted, this,
                [this](const QModelIndex& parent, int first, int last) {
                    if (parent.isValid()) return;
                    for (int r = first; r <= last; ++r) {
                        transactionView->expand(transactionProxyModel->index(r, 0, QModelIndex()));
                    }
                });

        if (_model->getOptionsModel())
        {
            // Add third party transaction URLs to context menu
            QStringList listUrls = GUIUtil::SplitSkipEmptyParts(_model->getOptionsModel()->getThirdPartyTxUrls(), "|");
            bool actions_created = false;
            for (int i = 0; i < listUrls.size(); ++i)
            {
                QString url = listUrls[i].trimmed();
                QString host = QUrl(url, QUrl::StrictMode).host();
                if (!host.isEmpty())
                {
                    if (!actions_created) {
                        contextMenu->addSeparator();
                        actions_created = true;
                    }
                    /*: Transactions table context menu action to show the
                        selected transaction in a third-party block explorer.
                        %1 is a stand-in argument for the URL of the explorer. */
                    contextMenu->addAction(tr("Show in %1").arg(host), [this, url] { openThirdPartyTxUrl(url); });
                }
            }
        }

        // show/hide column Watch-only
        updateWatchOnlyColumn(_model->wallet().haveWatchOnly());

        // Watch-only signal
        connect(_model, &WalletModel::notifyWatchonlyChanged, this, &TransactionView::updateWatchOnlyColumn);
    }
}

void TransactionView::changeEvent(QEvent* e)
{
    if (e->type() == QEvent::PaletteChange) {
        watchOnlyWidget->setItemIcon(
            TransactionFilterProxy::WatchOnlyFilter_Yes,
            m_platform_style->SingleColorIcon(QStringLiteral(":/icons/eye_plus")));
        watchOnlyWidget->setItemIcon(
            TransactionFilterProxy::WatchOnlyFilter_No,
            m_platform_style->SingleColorIcon(QStringLiteral(":/icons/eye_minus")));
    }

    QWidget::changeEvent(e);
}

void TransactionView::chooseDate(int idx)
{
    if (!transactionProxyModel) return;
    QDate current = QDate::currentDate();
    dateRangeWidget->setVisible(false);
    switch(dateWidget->itemData(idx).toInt())
    {
    case All:
        transactionProxyModel->setDateRange(
                std::nullopt,
                std::nullopt);
        break;
    case Today:
        transactionProxyModel->setDateRange(
                GUIUtil::StartOfDay(current),
                std::nullopt);
        break;
    case ThisWeek: {
        // Find last Monday
        QDate startOfWeek = current.addDays(-(current.dayOfWeek()-1));
        transactionProxyModel->setDateRange(
                GUIUtil::StartOfDay(startOfWeek),
                std::nullopt);

        } break;
    case ThisMonth:
        transactionProxyModel->setDateRange(
                GUIUtil::StartOfDay(QDate(current.year(), current.month(), 1)),
                std::nullopt);
        break;
    case LastMonth:
        transactionProxyModel->setDateRange(
                GUIUtil::StartOfDay(QDate(current.year(), current.month(), 1).addMonths(-1)),
                GUIUtil::StartOfDay(QDate(current.year(), current.month(), 1)));
        break;
    case ThisYear:
        transactionProxyModel->setDateRange(
                GUIUtil::StartOfDay(QDate(current.year(), 1, 1)),
                std::nullopt);
        break;
    case Range:
        dateRangeWidget->setVisible(true);
        dateRangeChanged();
        break;
    }
}

void TransactionView::chooseType(int idx)
{
    if(!transactionProxyModel)
        return;
    transactionProxyModel->setTypeFilter(
        typeWidget->itemData(idx).toInt());
}

void TransactionView::chooseAsset(int idx)
{
    if(!transactionProxyModel)
        return;
    transactionProxyModel->setAssetFilter(assetWidget->itemData(idx).toString());
}

void TransactionView::updateAssetFilterChoices()
{
    if (!model || !assetWidget)
        return;

    m_assets_present = model->getTransactionTableModel()->assetsPresent();
    rebuildAssetFilterItems();
}

void TransactionView::rebuildAssetFilterItems()
{
    if (!assetWidget) return;

    // Preserve the current selection across the rebuild. Selections are carried by
    // the asset id, so a token keeps its filter even if it gains a ticker meanwhile.
    const QString selected = assetWidget->currentData().toString();

    const QSignalBlocker blocker(assetWidget);
    assetWidget->clear();
    assetWidget->addItem(tr("All tokens"), QString());
    for (const CAsset& asset : m_assets_present) {
        const QString id = QString::fromStdString(asset.GetHex());
        // Show the registry ticker where there is one. An asset the registry has
        // not named has no identity beyond its 64-hex id, which does not fit the
        // drop-down, so it is elided in the middle with the full value in the
        // tooltip — the same treatment the amounts column gives it.
        const bool named = GUIUtil::assetIsNamed(asset);
        assetWidget->addItem(named ? GUIUtil::assetDisplayName(asset) : GUIUtil::ellipsizeMiddle(id), id);
        assetWidget->setItemData(assetWidget->count() - 1, id, Qt::ToolTipRole);
    }

    int restore = assetWidget->findData(selected);
    assetWidget->setCurrentIndex(restore >= 0 ? restore : 0);
    // If the previously selected token vanished, fall back to showing all.
    if (restore < 0 && !selected.isEmpty()) {
        transactionProxyModel->setAssetFilter(QString());
    }
}

void TransactionView::refreshAssetFilterNames()
{
    if (!assetWidget) return;
    // Never rebuild under an open drop-down: it would close the popup, or move an
    // entry out from under the pointer, mid-choice.
    if (assetWidget->view() && assetWidget->view()->isVisible()) return;

    // Row 0 is "All tokens"; the rest mirror m_assets_present in order.
    if (assetWidget->count() != static_cast<int>(m_assets_present.size()) + 1) return;
    for (size_t i = 0; i < m_assets_present.size(); ++i) {
        const CAsset& asset = m_assets_present[i];
        const QString shown = GUIUtil::assetIsNamed(asset)
            ? GUIUtil::assetDisplayName(asset)
            : GUIUtil::ellipsizeMiddle(QString::fromStdString(asset.GetHex()));
        if (assetWidget->itemText(static_cast<int>(i) + 1) != shown) {
            // A label appeared or changed; the sort order follows the names, so
            // rebuild the whole list rather than patching this one entry.
            updateAssetFilterChoices();
            return;
        }
    }
}

void TransactionView::chooseWatchonly(int idx)
{
    if(!transactionProxyModel)
        return;
    transactionProxyModel->setWatchOnlyFilter(
        static_cast<TransactionFilterProxy::WatchOnlyFilter>(watchOnlyWidget->itemData(idx).toInt()));
}

void TransactionView::changedSearch()
{
    // The typing delay can run out after shutdown has deleted the wallet's model,
    // and with it the table the filter reads through.
    if (!transactionProxyModel || !model)
        return;
    transactionProxyModel->setSearchString(search_widget->text());
}

void TransactionView::changedAmount()
{
    if (!transactionProxyModel || !model)
        return;
    CAmount amount_parsed = 0;
    if (BitcoinUnits::parse(model->getOptionsModel()->getDisplayUnit(), amountWidget->text(), &amount_parsed)) {
        transactionProxyModel->setMinAmount(amount_parsed);
    }
    else
    {
        transactionProxyModel->setMinAmount(0);
    }
}

void TransactionView::exportClicked()
{
    if (!model || !model->getOptionsModel()) {
        return;
    }

    // CSV is currently the only supported format
    QString filename = GUIUtil::getSaveFileName(this,
        tr("Export Transaction History"), QString(),
        /*: Expanded name of the CSV file format.
            See: https://en.wikipedia.org/wiki/Comma-separated_values. */
        tr("Comma separated file") + QLatin1String(" (*.csv)"), nullptr);

    if (filename.isNull())
        return;

    CSVModelWriter writer(filename);

    // name, column, role
    writer.setModel(transactionProxyModel);
    writer.addColumn(tr("Confirmed"), 0, TransactionTableModel::ConfirmedRole);
    if (model->wallet().haveWatchOnly())
        writer.addColumn(tr("Watch-only"), TransactionTableModel::Watchonly);
    writer.addColumn(tr("Date"), 0, TransactionTableModel::DateRole);
    writer.addColumn(tr("Type"), TransactionTableModel::Type, Qt::EditRole);
    writer.addColumn(tr("Label"), 0, TransactionTableModel::LabelRole);
    writer.addColumn(tr("Address"), 0, TransactionTableModel::AddressRole);
    writer.addColumn(BitcoinUnits::getAmountColumnTitle(model->getOptionsModel()->getDisplayUnit()), 0, TransactionTableModel::FormattedAmountRole);
    writer.addColumn(tr("ID"), 0, TransactionTableModel::TxHashRole);

    if(!writer.write()) {
        Q_EMIT message(tr("Exporting Failed"), tr("There was an error trying to save the transaction history to %1.").arg(filename),
            CClientUIInterface::MSG_ERROR);
    }
    else {
        Q_EMIT message(tr("Exporting Successful"), tr("The transaction history was successfully saved to %1.").arg(filename),
            CClientUIInterface::MSG_INFORMATION);
    }
}

void TransactionView::contextualMenu(const QPoint &point)
{
    QModelIndex index = transactionView->indexAt(point);
    QModelIndexList selection = transactionView->selectionModel()->selectedRows(0);
    if (selection.empty())
        return;

    // check if transaction can be abandoned, disable context menu action in case it doesn't
    uint256 hash;
    hash.SetHex(selection.at(0).data(TransactionTableModel::TxHashRole).toString().toStdString());
    // A native-Bitcoin row lives on the parent chain: the wallet-transaction actions
    // (abandon, RBF, CPFP, replace) have no Sequentia transaction to act on. Copying
    // address, id and amount work the same for every row.
    const bool parent_chain = selection.at(0).data(TransactionTableModel::ParentChainRole).toBool();
    abandonAction->setEnabled(!parent_chain && model->wallet().transactionCanBeAbandoned(hash));
    const bool can_bump = !parent_chain && model->wallet().transactionCanBeBumped(hash);
    bumpFeeAction->setEnabled(can_bump);
    speedUpAction->setEnabled(!parent_chain && model->canDoCPFP(hash));
    // Nearly the same condition as bumpable (unconfirmed, ours, opt-in RBF
    // signalled) minus one: a replacement is built from scratch and may be
    // confidential, so a wallet whose transactions come out blinded keeps this
    // even though it has lost the bump.
    replaceAction->setEnabled(!parent_chain && model->wallet().transactionCanBeReplaced(hash));
    // A greyed-out entry with no reason beside it is a feature the user has
    // simply lost: on a wallet holding confidential coins EVERY transaction is
    // unbumpable, and nothing on screen said so. The menu shows tooltips
    // (setToolTipsVisible above) and Qt serves them for disabled entries too, so
    // this is where the reason belongs.
    if (can_bump || parent_chain) {
        bumpFeeAction->setToolTip(bumpFeeAction->property("defaultToolTip").toString());
    } else {
        const bilingual_str why = model->wallet().transactionBumpRefusedReason(hash);
        bumpFeeAction->setToolTip(why.empty()
            ? bumpFeeAction->property("defaultToolTip").toString()
            : QStringLiteral("<qt><div style='width:260px'><b>%1</b><br/>%2</div></qt>")
                  .arg(tr("Not available for this transaction."),
                       QString::fromStdString(why.translated).toHtmlEscaped()));
    }
    copyAddressAction->setEnabled(GUIUtil::hasEntryData(transactionView, 0, TransactionTableModel::AddressRole));
    copyLabelAction->setEnabled(GUIUtil::hasEntryData(transactionView, 0, TransactionTableModel::LabelRole));

    if (index.isValid()) {
        GUIUtil::PopupMenu(contextMenu, transactionView->viewport()->mapToGlobal(point));
    }
}

void TransactionView::abandonTx()
{
    if(!transactionView || !transactionView->selectionModel())
        return;
    QModelIndexList selection = transactionView->selectionModel()->selectedRows(0);

    // get the hash from the TxHashRole (QVariant / QString)
    uint256 hash;
    QString hashQStr = selection.at(0).data(TransactionTableModel::TxHashRole).toString();
    hash.SetHex(hashQStr.toStdString());

    // Abandon the wallet transaction over the walletModel
    model->wallet().abandonTransaction(hash);

    // Update the table
    model->getTransactionTableModel()->updateTransaction(hashQStr, CT_UPDATED, false);
}

void TransactionView::bumpFee([[maybe_unused]] bool checked)
{
    if(!transactionView || !transactionView->selectionModel())
        return;
    QModelIndexList selection = transactionView->selectionModel()->selectedRows(0);

    // get the hash from the TxHashRole (QVariant / QString)
    uint256 hash;
    QString hashQStr = selection.at(0).data(TransactionTableModel::TxHashRole).toString();
    hash.SetHex(hashQStr.toStdString());

    // The window that asks belongs here, in the view: the model takes the answer.
    // Same window as Replace, with the payment fields hidden -- the question a
    // bump asks is the same one, minus the freedom to change what is being paid.
    const QPointer<TransactionView> self(this);
    ReplaceTxDialog dlg(model, hash, ReplaceTxDialog::Mode::Bump);
    if (dlg.exec() != QDialog::Accepted || !self || !model) return;

    uint256 newHash;
    if (model->bumpFee(hash, {dlg.feeAsset(), dlg.referencePerKvb()}, newHash)) {
        if (!self || !model) return;
        // Update the table
        transactionView->selectionModel()->clearSelection();
        model->getTransactionTableModel()->updateTransaction(hashQStr, CT_UPDATED, true);

        // The events processed here can start a shutdown or unload the wallet,
        // which delete the wallet's model, and on unload this view with it.
        qApp->processEvents();
        if (!self || !model) return;
        Q_EMIT bumpedFee(newHash);
    }
}

void TransactionView::speedUp([[maybe_unused]] bool checked)
{
    if (!transactionView || !transactionView->selectionModel())
        return;
    QModelIndexList selection = transactionView->selectionModel()->selectedRows(0);
    if (selection.isEmpty())
        return;

    uint256 hash;
    QString hashQStr = selection.at(0).data(TransactionTableModel::TxHashRole).toString();
    hash.SetHex(hashQStr.toStdString());

    const QPointer<TransactionView> self(this);
    ChildPaysDialog dlg(model, hash);
    if (!dlg.isUsable()) {
        GUIUtil::ShowMessageBox(this, QMessageBox::Critical, tr("Speed up"), tr("No spendable output to attach a child fee to."));
        return;
    }
    if (dlg.exec() != QDialog::Accepted || !self || !model) return;

    // Attach a child-pays-for-parent child over the walletModel.
    uint256 childHash;
    const WalletModel::ChildRequest req{dlg.outputIndex(), dlg.address(), dlg.amount(),
                                        {dlg.feeAsset(), dlg.referencePerKvb()}};
    if (model->createChildPaysForParent(hash, req, childHash)) {
        if (!self || !model) return;
        transactionView->selectionModel()->clearSelection();
        model->getTransactionTableModel()->updateTransaction(hashQStr, CT_UPDATED, true);
        // The events processed here can start a shutdown or unload the wallet,
        // which delete the wallet's model, and on unload this view with it.
        qApp->processEvents();
        if (!self || !model) return;
        Q_EMIT bumpedFee(childHash); // reuse the focus-after-fee-change signal
    }
}

void TransactionView::replace([[maybe_unused]] bool checked)
{
    if (!transactionView || !transactionView->selectionModel())
        return;
    QModelIndexList selection = transactionView->selectionModel()->selectedRows(0);
    if (selection.isEmpty())
        return;

    uint256 hash;
    QString hashQStr = selection.at(0).data(TransactionTableModel::TxHashRole).toString();
    hash.SetHex(hashQStr.toStdString());

    const QPointer<TransactionView> self(this);
    ReplaceTxDialog dlg(model, hash);
    if (dlg.exec() != QDialog::Accepted || !self || !model) return;

    // Build an opt-in-RBF replacement with brand-new outputs over the walletModel.
    uint256 newHash;
    const WalletModel::ReplacementRequest req{dlg.address(), dlg.sendAsset(), dlg.amount(),
                                              {dlg.feeAsset(), dlg.referencePerKvb()}};
    if (model->replaceTransaction(hash, req, newHash)) {
        if (!self || !model) return;
        transactionView->selectionModel()->clearSelection();
        model->getTransactionTableModel()->updateTransaction(hashQStr, CT_UPDATED, true);
        // The events processed here can start a shutdown or unload the wallet,
        // which delete the wallet's model, and on unload this view with it.
        qApp->processEvents();
        if (!self || !model) return;
        Q_EMIT bumpedFee(newHash); // reuse the focus-after-fee-change signal
    }
}

void TransactionView::copyAddress()
{
    GUIUtil::copyEntryData(transactionView, 0, TransactionTableModel::AddressRole);
}

void TransactionView::copyLabel()
{
    GUIUtil::copyEntryData(transactionView, 0, TransactionTableModel::LabelRole);
}

void TransactionView::copyAmount()
{
    GUIUtil::copyEntryData(transactionView, 0, TransactionTableModel::FormattedAmountRole);
}

void TransactionView::copyTxID()
{
    GUIUtil::copyEntryData(transactionView, 0, TransactionTableModel::TxHashRole);
}

void TransactionView::copyTxHex()
{
    GUIUtil::copyEntryData(transactionView, 0, TransactionTableModel::TxHexRole);
}

void TransactionView::copyTxPlainText()
{
    GUIUtil::copyEntryData(transactionView, 0, TransactionTableModel::TxPlainTextRole);
}

void TransactionView::editLabel()
{
    if(!transactionView->selectionModel() ||!model)
        return;
    QModelIndexList selection = transactionView->selectionModel()->selectedRows();
    if(!selection.isEmpty())
    {
        AddressTableModel *addressBook = model->getAddressTableModel();
        if(!addressBook)
            return;
        QString address = selection.at(0).data(TransactionTableModel::AddressRole).toString();
        if(address.isEmpty())
        {
            // If this transaction has no associated address, exit
            return;
        }
        // Is address in address book? Address book can miss address when a transaction is
        // sent from outside the UI.
        int idx = addressBook->lookupAddress(address);
        if(idx != -1)
        {
            // Edit sending / receiving address
            QModelIndex modelIdx = addressBook->index(idx, 0, QModelIndex());
            // Determine type of address, launch appropriate editor dialog type
            QString type = modelIdx.data(AddressTableModel::TypeRole).toString();

            auto dlg = new EditAddressDialog(
                type == AddressTableModel::Receive
                ? EditAddressDialog::EditReceivingAddress
                : EditAddressDialog::EditSendingAddress, this);
            dlg->setModel(addressBook);
            dlg->loadRow(idx);
            GUIUtil::ShowModalDialogAsynchronously(dlg);
        }
        else
        {
            // Add sending address
            auto dlg = new EditAddressDialog(EditAddressDialog::NewSendingAddress,
                this);
            dlg->setModel(addressBook);
            dlg->setAddress(address);
            GUIUtil::ShowModalDialogAsynchronously(dlg);
        }
    }
}

void TransactionView::showDetails()
{
    if(!transactionView->selectionModel())
        return;
    QModelIndexList selection = transactionView->selectionModel()->selectedRows();
    if(!selection.isEmpty())
    {
        TransactionDescDialog *dlg = new TransactionDescDialog(selection.at(0), model);
        dlg->setAttribute(Qt::WA_DeleteOnClose);
        dlg->show();
    }
}

void TransactionView::openThirdPartyTxUrl(QString url)
{
    if(!transactionView || !transactionView->selectionModel())
        return;
    QModelIndexList selection = transactionView->selectionModel()->selectedRows(0);
    if(!selection.isEmpty())
         QDesktopServices::openUrl(QUrl::fromUserInput(url.replace("%s", selection.at(0).data(TransactionTableModel::TxHashRole).toString())));
}

QWidget *TransactionView::createDateRangeWidget()
{
    dateRangeWidget = new QFrame();
    dateRangeWidget->setFrameStyle(QFrame::Panel | QFrame::Raised);
    dateRangeWidget->setContentsMargins(1,1,1,1);
    QHBoxLayout *layout = new QHBoxLayout(dateRangeWidget);
    layout->setContentsMargins(0,0,0,0);
    layout->addSpacing(23);
    layout->addWidget(new QLabel(tr("Range:")));

    dateFrom = new QDateTimeEdit(this);
    dateFrom->setDisplayFormat("dd/MM/yy");
    dateFrom->setCalendarPopup(true);
    dateFrom->setMinimumWidth(100);
    dateFrom->setDate(QDate::currentDate().addDays(-7));
    layout->addWidget(dateFrom);
    layout->addWidget(new QLabel(tr("to")));

    dateTo = new QDateTimeEdit(this);
    dateTo->setDisplayFormat("dd/MM/yy");
    dateTo->setCalendarPopup(true);
    dateTo->setMinimumWidth(100);
    dateTo->setDate(QDate::currentDate());
    layout->addWidget(dateTo);
    layout->addStretch();

    // Hide by default
    dateRangeWidget->setVisible(false);

    // Notify on change
    connect(dateFrom, &QDateTimeEdit::dateChanged, this, &TransactionView::dateRangeChanged);
    connect(dateTo, &QDateTimeEdit::dateChanged, this, &TransactionView::dateRangeChanged);

    return dateRangeWidget;
}

void TransactionView::dateRangeChanged()
{
    if(!transactionProxyModel)
        return;
    transactionProxyModel->setDateRange(
            GUIUtil::StartOfDay(dateFrom->date()),
            GUIUtil::StartOfDay(dateTo->date()).addDays(1));
}

void TransactionView::focusTransaction(const QModelIndex &idx)
{
    if(!transactionProxyModel)
        return;
    QModelIndex targetIdx = transactionProxyModel->mapFromSource(idx);
    transactionView->scrollTo(targetIdx);
    transactionView->setCurrentIndex(targetIdx);
    transactionView->setFocus();
}

void TransactionView::focusTransaction(const uint256& txid)
{
    if (!transactionProxyModel || !model)
        return;

    const QModelIndexList results = this->model->getTransactionTableModel()->match(
        this->model->getTransactionTableModel()->index(0,0),
        TransactionTableModel::TxHashRole,
        QString::fromStdString(txid.ToString()), -1);

    transactionView->setFocus();
    transactionView->selectionModel()->clearSelection();
    for (const QModelIndex& index : results) {
        const QModelIndex targetIndex = transactionProxyModel->mapFromSource(index);
        transactionView->selectionModel()->select(
            targetIndex,
            QItemSelectionModel::Rows | QItemSelectionModel::Select);
        // Called once per destination to ensure all results are in view, unless
        // transactions are not ordered by (ascending or descending) date.
        transactionView->scrollTo(targetIndex);
        // scrollTo() does not scroll far enough the first time when transactions
        // are ordered by ascending date.
        if (index == results[0]) transactionView->scrollTo(targetIndex);
    }
}

// Need to override default Ctrl+C action for amount as default behaviour is just to copy DisplayRole text
bool TransactionView::eventFilter(QObject *obj, QEvent *event)
{
    if (event->type() == QEvent::KeyPress)
    {
        QKeyEvent *ke = static_cast<QKeyEvent *>(event);
        if (ke->key() == Qt::Key_C && ke->modifiers().testFlag(Qt::ControlModifier))
        {
             GUIUtil::copyEntryData(transactionView, 0, TransactionTableModel::TxPlainTextRole);
             return true;
        }
    }
    return QWidget::eventFilter(obj, event);
}

// show/hide column Watch-only
void TransactionView::updateWatchOnlyColumn(bool fHaveWatchOnly)
{
    watchOnlyWidget->setVisible(fHaveWatchOnly);
    transactionView->setColumnHidden(TransactionTableModel::Watchonly, !fHaveWatchOnly);
}
