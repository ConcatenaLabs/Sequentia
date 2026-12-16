// Copyright (c) 2011-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <qt/receivecoinsdialog.h>
#include <qt/forms/ui_receivecoinsdialog.h>

#include <qt/addresstablemodel.h>
#include <qt/bitcoinunits.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <qt/receiverequestdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/walletmodel.h>

#include <QAction>
#include <QCheckBox>
#include <QCursor>
#include <QFontMetrics>
#include <QHeaderView>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QScrollBar>
#include <QSettings>
#include <QTextDocument>

ReceiveCoinsDialog::ReceiveCoinsDialog(const PlatformStyle *_platformStyle, QWidget *parent) :
    QDialog(parent, GUIUtil::dialog_flags),
    ui(new Ui::ReceiveCoinsDialog),
    model(nullptr),
    platformStyle(_platformStyle)
{
    ui->setupUi(this);

    // Hide URI-specific fields, since we don't support URIs
    ui->label_5->hide();
    ui->label->hide(); ui->reqAmount->hide();
    ui->label_3->hide(); ui->reqMessage->hide();

    // SEQUENTIA: opt-in confidential (blinded) receive address. Default OFF — new addresses are
    // explicit (Bitcoin-identical, tb1…) by default; tick this to generate a confidential address.
    m_reqConfidential = new QCheckBox(tr("Confidential"), this);
    m_reqConfidential->setToolTip(tr("Hide what you receive. On a confidential address, the amount and which asset "
                                     "it is stay visible only to you and the sender — everyone else sees that a "
                                     "payment happened, but not what moved. The payment confirms like any other, "
                                     "and the address looks different (it is longer)."));
    ui->horizontalLayout_6->addWidget(m_reqConfidential);

    if (!_platformStyle->getImagesOnButtons()) {
        ui->clearButton->setIcon(QIcon());
        ui->receiveButton->setIcon(QIcon());
        ui->showRequestButton->setIcon(QIcon());
        ui->removeRequestButton->setIcon(QIcon());
    } else {
        ui->clearButton->setIcon(_platformStyle->SingleColorIcon(":/icons/remove"));
        ui->receiveButton->setIcon(_platformStyle->SingleColorIcon(":/icons/receiving_addresses"));
        ui->showRequestButton->setIcon(_platformStyle->SingleColorIcon(":/icons/eye"));
        ui->removeRequestButton->setIcon(_platformStyle->SingleColorIcon(":/icons/remove"));
    }

    // context menu
    connect(ui->recentRequestsView, &QWidget::customContextMenuRequested, this, &ReceiveCoinsDialog::showMenu);

    connect(ui->clearButton, &QPushButton::clicked, this, &ReceiveCoinsDialog::clear);

    QTableView* tableView = ui->recentRequestsView;
    tableView->verticalHeader()->hide();
    tableView->setAlternatingRowColors(true);
    tableView->setSelectionBehavior(QAbstractItemView::SelectRows);
    tableView->setSelectionMode(QAbstractItemView::ContiguousSelection);
    // The address gets whatever width is left over.
    tableView->horizontalHeader()->setStretchLastSection(true);
    // Rows must fit the in-place label editor, not just the drawn text: a
    // QLineEdit needs frame and margins on top of the font height, and with the
    // enlarged base font the default row height clipped what was being typed.
    {
        const int text_height = QFontMetrics(tableView->font()).height();
        const int editor_height = QLineEdit(tableView).sizeHint().height();
        tableView->verticalHeader()->setDefaultSectionSize(qMax(text_height, editor_height) + 4);
    }

    QSettings settings;
    if (!tableView->horizontalHeader()->restoreState(settings.value("RecentRequestsViewHeaderState").toByteArray())) {
        tableView->setColumnWidth(RecentRequestsTableModel::Date, DATE_COLUMN_WIDTH);
#if 0
        tableView->setColumnWidth(RecentRequestsTableModel::Label, LABEL_COLUMN_WIDTH);
        tableView->setColumnWidth(RecentRequestsTableModel::Amount, AMOUNT_MINIMUM_COLUMN_WIDTH);
        tableView->horizontalHeader()->setMinimumSectionSize(MINIMUM_COLUMN_WIDTH);
        tableView->horizontalHeader()->setStretchLastSection(true);
#endif
    }
}

void ReceiveCoinsDialog::setModel(WalletModel *_model)
{
    this->model = _model;

    if(_model && _model->getOptionsModel())
    {
        _model->getRecentRequestsTableModel()->sort(RecentRequestsTableModel::Date, Qt::DescendingOrder);
        connect(_model->getOptionsModel(), &OptionsModel::displayUnitChanged, this, &ReceiveCoinsDialog::updateDisplayUnit);
        updateDisplayUnit();

        QTableView* tableView = ui->recentRequestsView;
        tableView->setModel(_model->getRecentRequestsTableModel());
        tableView->sortByColumn(RecentRequestsTableModel::Date, Qt::DescendingOrder);

        connect(tableView->selectionModel(),
            &QItemSelectionModel::selectionChanged, this,
            &ReceiveCoinsDialog::recentRequestsView_selectionChanged);

        // Populate address type dropdown and select default
        auto add_address_type = [&](OutputType type, const QString& text, const QString& tooltip) {
            const auto index = ui->addressType->count();
            ui->addressType->addItem(text, (int) type);
            ui->addressType->setItemData(index, tooltip, Qt::ToolTipRole);
            if (model->wallet().getDefaultAddressType() == type) ui->addressType->setCurrentIndex(index);
        };
        add_address_type(OutputType::LEGACY, "Base58 (Legacy)", "Not recommended due to higher fees and less protection against typos.");
        add_address_type(OutputType::P2SH_SEGWIT, "Base58 (P2SH-SegWit)", "Generates an address compatible with older wallets.");
        add_address_type(OutputType::BECH32, "Bech32 (SegWit)", "Generates a native segwit address (BIP-173). Some old wallets don't support it.");
        if (model->wallet().taprootEnabled()) {
            add_address_type(OutputType::BECH32M, "Bech32m (Taproot)", "Bech32m (BIP-350) is an upgrade to Bech32, wallet support is still limited.");
        }

        // Set the button to be enabled or disabled based on whether the wallet can give out new addresses.
        ui->receiveButton->setEnabled(model->wallet().canGetAddresses());

        // Enable/disable the receive button if the wallet is now able/unable to give out new addresses.
        connect(model, &WalletModel::canGetAddressesChanged, this, [this] {
            if (model) ui->receiveButton->setEnabled(model->wallet().canGetAddresses());
        });
    }
}

ReceiveCoinsDialog::~ReceiveCoinsDialog()
{
    QSettings settings;
    settings.setValue("RecentRequestsViewHeaderState", ui->recentRequestsView->horizontalHeader()->saveState());
    delete ui;
}

void ReceiveCoinsDialog::clear()
{
    ui->reqAmount->clear();
    ui->reqLabel->setText("");
    ui->reqMessage->setText("");
    updateDisplayUnit();
}

void ReceiveCoinsDialog::reject()
{
    clear();
}

void ReceiveCoinsDialog::accept()
{
    clear();
}

void ReceiveCoinsDialog::updateDisplayUnit()
{
    if(model && model->getOptionsModel())
    {
        ui->reqAmount->setDisplayUnit(model->getOptionsModel()->getDisplayUnit());
    }
}

void ReceiveCoinsDialog::on_receiveButton_clicked()
{
    if(!model || !model->getOptionsModel() || !model->getAddressTableModel() || !model->getRecentRequestsTableModel())
        return;

    QString address;
    QString label = ui->reqLabel->text();
    /* Generate new receiving address */
    const OutputType address_type = (OutputType)ui->addressType->currentData().toInt();
    // A locked wallet asks for its passphrase in a dialog with an event loop of
    // its own. Should the wallet model, or this dialog with its view, be
    // deleted while that loop runs, neither may be used afterwards.
    const QPointer<ReceiveCoinsDialog> self(this);
    const QPointer<WalletModel> wallet_model(model);
    address = model->getAddressTableModel()->addRow(AddressTableModel::Receive, label, "", address_type, m_reqConfidential && m_reqConfidential->isChecked());
    if (!self || !wallet_model) return;

    switch(model->getAddressTableModel()->getEditStatus())
    {
    case AddressTableModel::EditStatus::OK: {
        // Success
        SendCoinsRecipient info(address, label,
            ui->reqAmount->value(), ui->reqMessage->text());
        ReceiveRequestDialog *dialog = new ReceiveRequestDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setModel(model);
        dialog->setInfo(info);
        dialog->show();

        /* Store request for later reference */
        model->getRecentRequestsTableModel()->addNewRequest(info);
        break;
    }
    case AddressTableModel::EditStatus::WALLET_UNLOCK_FAILURE: {
        const QPointer<QMessageBox> box = new QMessageBox(QMessageBox::Critical, windowTitle(),
            tr("Could not unlock wallet."),
            QMessageBox::Ok, this);
        box->setDefaultButton(QMessageBox::Ok);
        box->exec();
        delete box;
        if (!self) return;
        break;
    }
    case AddressTableModel::EditStatus::KEY_GENERATION_FAILURE: {
        const QPointer<QMessageBox> box = new QMessageBox(QMessageBox::Critical, windowTitle(),
            tr("Could not generate new %1 address").arg(QString::fromStdString(FormatOutputType(address_type))),
            QMessageBox::Ok, this);
        box->setDefaultButton(QMessageBox::Ok);
        box->exec();
        delete box;
        if (!self) return;
        break;
    }
    // These aren't valid return values for our action
    case AddressTableModel::EditStatus::INVALID_ADDRESS:
    case AddressTableModel::EditStatus::DUPLICATE_ADDRESS:
    case AddressTableModel::EditStatus::NO_CHANGES:
        assert(false);
    }
    clear();
}

void ReceiveCoinsDialog::on_recentRequestsView_doubleClicked(const QModelIndex &index)
{
    // A double click on the label edits it in place (the view opens the editor
    // itself); opening the request popup on top of that would fight the editor.
    if (index.column() == RecentRequestsTableModel::Label) return;
    if (!model || !model->getRecentRequestsTableModel()) return;
    const RecentRequestsTableModel *submodel = model->getRecentRequestsTableModel();
    ReceiveRequestDialog *dialog = new ReceiveRequestDialog(this);
    dialog->setModel(model);
    dialog->setInfo(submodel->entry(index.row()).recipient);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->show();
}

void ReceiveCoinsDialog::recentRequestsView_selectionChanged(const QItemSelection &selected, const QItemSelection &deselected)
{
    // Enable Show/Remove buttons only if anything is selected.
    bool enable = !ui->recentRequestsView->selectionModel()->selectedRows().isEmpty();
    ui->showRequestButton->setEnabled(enable);
    ui->removeRequestButton->setEnabled(enable);
}

void ReceiveCoinsDialog::on_showRequestButton_clicked()
{
    if(!model || !model->getRecentRequestsTableModel() || !ui->recentRequestsView->selectionModel())
        return;
    QModelIndexList selection = ui->recentRequestsView->selectionModel()->selectedRows();

    for (const QModelIndex& index : selection) {
        on_recentRequestsView_doubleClicked(index);
    }
}

void ReceiveCoinsDialog::on_removeRequestButton_clicked()
{
    if(!model || !model->getRecentRequestsTableModel() || !ui->recentRequestsView->selectionModel())
        return;
    QModelIndexList selection = ui->recentRequestsView->selectionModel()->selectedRows();
    if(selection.empty())
        return;
    // correct for selection mode ContiguousSelection
    QModelIndex firstIndex = selection.at(0);
    model->getRecentRequestsTableModel()->removeRows(firstIndex.row(), selection.length(), firstIndex.parent());
}

QModelIndex ReceiveCoinsDialog::selectedRow()
{
    if(!model || !model->getRecentRequestsTableModel() || !ui->recentRequestsView->selectionModel())
        return QModelIndex();
    QModelIndexList selection = ui->recentRequestsView->selectionModel()->selectedRows();
    if(selection.empty())
        return QModelIndex();
    // correct for selection mode ContiguousSelection
    QModelIndex firstIndex = selection.at(0);
    return firstIndex;
}

// copy column of selected row to clipboard
void ReceiveCoinsDialog::copyColumnToClipboard(int column)
{
    if (!model || !model->getRecentRequestsTableModel()) {
        return;
    }
    QModelIndex firstIndex = selectedRow();
    if (!firstIndex.isValid()) {
        return;
    }
    GUIUtil::setClipboard(model->getRecentRequestsTableModel()->index(firstIndex.row(), column).data(Qt::EditRole).toString());
}

// context menu
void ReceiveCoinsDialog::showMenu(const QPoint &point)
{
    const QModelIndex sel = selectedRow();
    if (!sel.isValid() || !model) {
        return;
    }

    const RecentRequestsTableModel* const submodel = model->getRecentRequestsTableModel();
    if (!submodel) {
        return;
    }
    const RecentRequestEntry& req = submodel->entry(sel.row());
    const QString address = req.recipient.address;
    const QString label = req.recipient.label;
    const QString message = req.recipient.message;
    const CAmount amount = req.recipient.amount;
    const QString amount_text = (amount != 0 && model->getOptionsModel())
        ? BitcoinUnits::format(model->getOptionsModel()->getDisplayUnit(), amount, false, BitcoinUnits::SeparatorStyle::NEVER)
        : QString();

    // A popup menu is not modal, so a wallet unload or shutdown arriving while
    // it is open can delete this dialog and its model: keep copies of the texts,
    // belong to no widget of the dialog, and run no nested event loop.
    auto* menu = new QMenu;
    menu->setObjectName(QStringLiteral("receiveContextMenu"));
    menu->setAttribute(Qt::WA_DeleteOnClose);
    connect(this, &QObject::destroyed, menu, &QWidget::close);
    menu->addAction(tr("&Copy address"), [address] { GUIUtil::setClipboard(address); });
    QAction* copy_label = menu->addAction(tr("Copy &label"), [label] { GUIUtil::setClipboard(label); });
    copy_label->setDisabled(label.isEmpty());
    menu->addAction(tr("&Edit label"), [self = QPointer<ReceiveCoinsDialog>(this)] {
        if (self) self->editLabel();
    });
    QAction* copy_message = menu->addAction(tr("Copy &message"), [message] { GUIUtil::setClipboard(message); });
    copy_message->setDisabled(message.isEmpty());
    QAction* copy_amount = menu->addAction(tr("Copy &amount"), [amount_text] { GUIUtil::setClipboard(amount_text); });
    copy_amount->setDisabled(amount_text.isEmpty());

    menu->popup(QCursor::pos());
}

// context menu action: copy address
void ReceiveCoinsDialog::copyAddress()
{
    if (!model || !model->getRecentRequestsTableModel()) {
        return;
    }
    const QModelIndex sel = selectedRow();
    if (!sel.isValid()) {
        return;
    }

    const RecentRequestsTableModel* const submodel = model->getRecentRequestsTableModel();
    const QString address = submodel->entry(sel.row()).recipient.address;
    GUIUtil::setClipboard(address);
}

// context menu action: copy label
void ReceiveCoinsDialog::copyLabel()
{
    copyColumnToClipboard(RecentRequestsTableModel::Label);
}

// context menu action: copy message
void ReceiveCoinsDialog::copyMessage()
{
    if (!model || !model->getRecentRequestsTableModel()) return;
    const QModelIndex sel = selectedRow();
    if (!sel.isValid()) return;
    GUIUtil::setClipboard(model->getRecentRequestsTableModel()->entry(sel.row()).recipient.message);
}

// context menu action: copy amount
void ReceiveCoinsDialog::copyAmount()
{
    if (!model || !model->getRecentRequestsTableModel() || !model->getOptionsModel()) return;
    const QModelIndex sel = selectedRow();
    if (!sel.isValid()) return;
    const CAmount amount = model->getRecentRequestsTableModel()->entry(sel.row()).recipient.amount;
    GUIUtil::setClipboard(BitcoinUnits::format(model->getOptionsModel()->getDisplayUnit(), amount, false, BitcoinUnits::SeparatorStyle::NEVER));
}

// context menu action: edit the label in place
void ReceiveCoinsDialog::editLabel()
{
    if (!model || !model->getRecentRequestsTableModel()) return;
    const QModelIndex sel = selectedRow();
    if (!sel.isValid()) return;
    const QModelIndex idx = model->getRecentRequestsTableModel()->index(sel.row(), RecentRequestsTableModel::Label);
    ui->recentRequestsView->setCurrentIndex(idx);
    ui->recentRequestsView->edit(idx);
}
