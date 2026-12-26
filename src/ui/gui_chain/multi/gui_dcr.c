#include "gui_dcr.h"
#include "gui_chain_components.h"
#include "user_memory.h"
#include "account_manager.h"
#include "account_public_info.h"
#include "gui_chain.h"
#include "keystore.h"
#include "screen_manager.h"

static bool g_isMulti = false;
static URParseResult *g_urResult = NULL;
static URParseMultiResult *g_urMultiResult = NULL;
static void *g_parseResult = NULL;
static DisplayDcrTx *g_dcrData = NULL;

static bool g_msgIsMulti = false;
static URParseResult *g_msgUrResult = NULL;
static URParseMultiResult *g_msgUrMultiResult = NULL;
static void *g_msgParseResult = NULL;
static DisplayDcrMessage *g_dcrMsgData = NULL;

#define CHECK_FREE_DCR_PARSE_RESULT(result)                                                         \
    if (result != NULL)                                                                             \
    {                                                                                               \
        free_TransactionParseResult_DisplayDcrTx((PtrT_TransactionParseResult_DisplayDcrTx)result); \
        result = NULL;                                                                              \
    }

#define CHECK_FREE_DCR_MSG_PARSE_RESULT(result)                                                               \
    if (result != NULL)                                                                                       \
    {                                                                                                         \
        free_TransactionParseResult_DisplayDcrMessage((PtrT_TransactionParseResult_DisplayDcrMessage)result); \
        result = NULL;                                                                                        \
    }

static char *ResolveDcrTxAccountKey(void *data)
{
    uint8_t networkId = 0;
    uint32_t accountIndex = 0;
    if (!dcr_inspect_tx_target(data, &networkId, &accountIndex)) {
        return GetCurrentAccountPublicKey(XPUB_TYPE_DCR_0);
    }
    ChainType chain = GetDcrXpubType(networkId, accountIndex);
    if (chain == XPUB_TYPE_NUM) {
        return NULL;
    }
    return GetCurrentAccountPublicKey(chain);
}

static char *ResolveDcrMsgAccountKey(void *data)
{
    uint8_t networkId = 0;
    uint32_t accountIndex = 0;
    if (!dcr_inspect_msg_target(data, &networkId, &accountIndex)) {
        return GetCurrentAccountPublicKey(XPUB_TYPE_DCR_0);
    }
    ChainType chain = GetDcrXpubType(networkId, accountIndex);
    if (chain == XPUB_TYPE_NUM) {
        return NULL;
    }
    return GetCurrentAccountPublicKey(chain);
}

void GuiSetDcrUrData(URParseResult *urResult, URParseMultiResult *urMultiResult, bool multi)
{
    g_urResult = urResult;
    g_urMultiResult = urMultiResult;
    g_isMulti = multi;
}

static void *DcrUrData(void)
{
    if (g_isMulti) {
        return g_urMultiResult != NULL ? g_urMultiResult->data : NULL;
    }
    return g_urResult != NULL ? g_urResult->data : NULL;
}

void *GuiGetDcrGUIData(void)
{
    CHECK_FREE_DCR_PARSE_RESULT(g_parseResult);
    g_dcrData = NULL;
    void *data = DcrUrData();
    if (data == NULL) {
        return NULL;
    }
    char *dpub = ResolveDcrTxAccountKey(data);

    PtrT_TransactionParseResult_DisplayDcrTx parseResult = NULL;
    do {
        parseResult = parse_dcr_tx(data, dpub);
        g_parseResult = (void *)parseResult;
        CHECK_CHAIN_BREAK(parseResult);
        g_dcrData = parseResult->data;
    } while (0);
    return g_parseResult;
}

static lv_obj_t *GuiDcrTxItemList(lv_obj_t *parent, const char *title, VecFFI_DisplayDcrTxItem *items, const char *tag, lv_obj_t *last_view)
{
    lv_obj_t *label, *container;
    uint16_t height = 0;

    container = CreateTransactionContentContainer(parent, 408, height);
    if (last_view != NULL) {
        lv_obj_align_to(container, last_view, LV_ALIGN_OUT_BOTTOM_LEFT, 0, 24);
    } else {
        lv_obj_align(container, LV_ALIGN_TOP_LEFT, 0, 0);
    }

    height += 16;

    label = GuiCreateIllustrateLabel(container, title);
    lv_obj_align(label, LV_ALIGN_TOP_LEFT, 24, height);
    lv_obj_set_style_text_color(label, WHITE_COLOR, LV_PART_MAIN);
    lv_obj_set_style_text_opa(label, LV_OPA_56, LV_PART_MAIN | LV_STATE_DEFAULT);

    height += 30;

    for (size_t i = 0; i < items->size; i++) {
        lv_obj_t *valueLabel, *indexLabel, *addressLabel;
        uint16_t innerHeight = 0;
        if (i > 0) {
            innerHeight += 16;
        }
        lv_obj_t *innerContainer = GuiCreateContainerWithParent(container, 360, innerHeight);
        lv_obj_set_style_bg_opa(innerContainer, 0, LV_PART_MAIN | LV_STATE_DEFAULT);
        lv_obj_align(innerContainer, LV_ALIGN_TOP_LEFT, 24, height);

        char order[8] = {0};
        snprintf_s(order, sizeof(order), "#%d", (int)(i + 1));
        indexLabel = GuiCreateIllustrateLabel(innerContainer, order);
        lv_obj_align(indexLabel, LV_ALIGN_TOP_LEFT, 0, innerHeight);

        valueLabel = GuiCreateIllustrateLabel(innerContainer, items->data[i].value);
        lv_obj_set_style_text_color(valueLabel, ORANGE_COLOR, LV_PART_MAIN);
        lv_obj_align_to(valueLabel, indexLabel, LV_ALIGN_OUT_RIGHT_MID, 16, 0);

        if (tag != NULL) {
            lv_obj_t *tagContainer = GuiCreateContainerWithParent(innerContainer, 87, 30);
            lv_obj_set_style_radius(tagContainer, 16, LV_PART_MAIN | LV_STATE_DEFAULT);
            lv_obj_set_style_bg_color(tagContainer, WHITE_COLOR, LV_PART_MAIN | LV_STATE_DEFAULT);
            lv_obj_set_style_bg_opa(tagContainer, 30, LV_PART_MAIN | LV_STATE_DEFAULT);
            lv_obj_t *tagLabel = lv_label_create(tagContainer);
            lv_label_set_text(tagLabel, tag);
            lv_obj_set_style_text_font(tagLabel, g_defIllustrateFont, LV_PART_MAIN);
            lv_obj_set_style_text_color(tagLabel, WHITE_COLOR, LV_PART_MAIN);
            lv_obj_set_style_text_opa(tagLabel, 163, LV_PART_MAIN);
            lv_obj_align(tagLabel, LV_ALIGN_CENTER, 0, 0);
            lv_obj_align_to(tagContainer, valueLabel, LV_ALIGN_OUT_RIGHT_MID, 16, 0);
        }

        innerHeight += 30;

        addressLabel = GuiCreateIllustrateLabel(innerContainer, items->data[i].address);
        lv_obj_set_width(addressLabel, 360);
        lv_label_set_long_mode(addressLabel, LV_LABEL_LONG_WRAP);
        lv_obj_align(addressLabel, LV_ALIGN_TOP_LEFT, 0, innerHeight);
        lv_obj_update_layout(addressLabel);

        innerHeight += lv_obj_get_height(addressLabel);

        lv_obj_set_height(innerContainer, innerHeight);
        lv_obj_update_layout(innerContainer);

        height += innerHeight;
    }

    height += 16;

    lv_obj_set_height(container, height);
    lv_obj_update_layout(container);

    return container;
}

static lv_obj_t *GuiDcrTextCard(lv_obj_t *parent, const char *title, const char *body, lv_color_t bodyColor, lv_obj_t *last_view)
{
    uint16_t height = 16;
    lv_obj_t *container = CreateTransactionContentContainer(parent, 408, height);
    if (last_view != NULL) {
        lv_obj_align_to(container, last_view, LV_ALIGN_OUT_BOTTOM_LEFT, 0, 24);
    } else {
        lv_obj_align(container, LV_ALIGN_TOP_LEFT, 0, 0);
    }

    lv_obj_t *titleLabel = GuiCreateIllustrateLabel(container, title);
    lv_obj_align(titleLabel, LV_ALIGN_TOP_LEFT, 24, height);
    lv_obj_set_style_text_color(titleLabel, WHITE_COLOR, LV_PART_MAIN);
    lv_obj_set_style_text_opa(titleLabel, LV_OPA_56, LV_PART_MAIN | LV_STATE_DEFAULT);
    height += 32;

    lv_obj_t *bodyLabel = GuiCreateIllustrateLabel(container, body != NULL ? body : "");
    lv_obj_set_width(bodyLabel, 360);
    lv_label_set_long_mode(bodyLabel, LV_LABEL_LONG_WRAP);
    lv_obj_set_style_text_color(bodyLabel, bodyColor, LV_PART_MAIN);
    lv_obj_align(bodyLabel, LV_ALIGN_TOP_LEFT, 24, height);
    lv_obj_update_layout(bodyLabel);
    height += lv_obj_get_height(bodyLabel) + 16;

    lv_obj_set_height(container, height);
    lv_obj_update_layout(container);
    return container;
}

void GuiDcrTxOverview(lv_obj_t *parent, void *totalData)
{
    (void)totalData;
    if (g_dcrData == NULL) {
        return;
    }

    lv_obj_set_size(parent, 408, 480);
    lv_obj_add_flag(parent, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(parent, LV_OBJ_FLAG_CLICKABLE);

    lv_obj_t *container = GuiCreateContainerWithParent(parent, 408, 480);
    lv_obj_add_flag(container, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(container, LV_OBJ_FLAG_CLICKABLE);

    lv_obj_t *last_view = NULL;

    if (g_dcrData->network != NULL) {
        last_view = CreateTransactionItemView(container, _("Network"), g_dcrData->network, last_view);
    }
    if (g_dcrData->account_label != NULL) {
        last_view = CreateTransactionItemView(container, _("Account"), g_dcrData->account_label, last_view);
    }

    if (g_dcrData->is_ticket_purchase) {
        last_view = CreateTransactionItemView(container, "Type", "Ticket Purchase (SStx)", last_view);
        if (g_dcrData->ticket_price != NULL) {
            last_view = CreateTransactionItemView(container, "Ticket Price", g_dcrData->ticket_price, last_view);
        }
        last_view = CreateTransactionItemView(container, _("Fee"), g_dcrData->fee_value, last_view);
        if (g_dcrData->ticket_voting_address != NULL) {
            last_view = GuiDcrTextCard(container, "Voting Rights", g_dcrData->ticket_voting_address, WHITE_COLOR, last_view);
        }
        if (g_dcrData->ticket_commitments != NULL && g_dcrData->ticket_commitments->size > 0) {
            last_view = GuiDcrTxItemList(container, "Reward Commitment", g_dcrData->ticket_commitments, NULL, last_view);
        }
    } else {
        last_view = CreateTransactionItemView(container, _("Amount"), g_dcrData->total_send_value, last_view);
        last_view = CreateTransactionItemView(container, _("Fee"), g_dcrData->fee_value, last_view);
    }

    if (g_dcrData->lock_time != NULL) {
        last_view = CreateTransactionItemView(container, _("Lock Time"), g_dcrData->lock_time, last_view);
    }
    if (g_dcrData->has_nonfinal_sequence) {
        const char *warn = g_dcrData->lock_time != NULL
                               ? "Non-final input sequence: Lock Time is active."
                               : "Non-final input sequence set on at least one input.";
        last_view = GuiDcrTextCard(container, "Sequence Warning", warn, ORANGE_COLOR, last_view);
    }
    if (g_dcrData->expiry != NULL) {
        last_view = CreateTransactionItemView(container, _("Expiry"), g_dcrData->expiry, last_view);
    }

    if (g_dcrData->from != NULL && g_dcrData->from->size > 0) {
        last_view = GuiDcrTxItemList(container, _("From"), g_dcrData->from, NULL, last_view);
    }
    if (g_dcrData->to != NULL && g_dcrData->to->size > 0) {
        last_view = GuiDcrTxItemList(container, _("To"), g_dcrData->to, NULL, last_view);
    }
    if (g_dcrData->change != NULL && g_dcrData->change->size > 0) {
        last_view = GuiDcrTxItemList(container, _("Change"), g_dcrData->change, _("Change"), last_view);
    }
    if (g_dcrData->op_returns != NULL && g_dcrData->op_returns->size > 0) {
        for (size_t i = 0; i < g_dcrData->op_returns->size; i++) {
            last_view = GuiDcrTextCard(container, "OP_RETURN", g_dcrData->op_returns->data[i].text, WHITE_COLOR, last_view);
        }
    }
}

PtrT_TransactionCheckResult GuiGetDcrCheckResult(void)
{
    void *data = DcrUrData();
    char *dpub = ResolveDcrTxAccountKey(data);
    return check_dcr_tx(data, dpub);
}

UREncodeResult *GuiGetDcrSignQrCodeData(void)
{
    void *data = DcrUrData();
    return SignInternal(sign_dcr_tx, data);
}

UREncodeResult *GuiGetDcrSignUrDataUnlimited(void)
{
    void *data = DcrUrData();
    return SignInternal(sign_dcr_tx_unlimited, data);
}

void FreeDcrMemory(void)
{
    CHECK_FREE_UR_RESULT(g_urResult, false);
    CHECK_FREE_UR_RESULT(g_urMultiResult, true);
    CHECK_FREE_DCR_PARSE_RESULT(g_parseResult);
    g_dcrData = NULL;
}

void GuiSetDcrMsgUrData(URParseResult *urResult, URParseMultiResult *urMultiResult, bool multi)
{
    g_msgUrResult = urResult;
    g_msgUrMultiResult = urMultiResult;
    g_msgIsMulti = multi;
}

static void *DcrMsgUrData(void)
{
    if (g_msgIsMulti) {
        return g_msgUrMultiResult != NULL ? g_msgUrMultiResult->data : NULL;
    }
    return g_msgUrResult != NULL ? g_msgUrResult->data : NULL;
}

void *GuiGetDcrMsgGUIData(void)
{
    CHECK_FREE_DCR_MSG_PARSE_RESULT(g_msgParseResult);
    g_dcrMsgData = NULL;
    void *data = DcrMsgUrData();
    if (data == NULL) {
        return NULL;
    }
    char *dpub = ResolveDcrMsgAccountKey(data);

    PtrT_TransactionParseResult_DisplayDcrMessage parseResult = NULL;
    do {
        parseResult = parse_dcr_message(data, dpub);
        g_msgParseResult = (void *)parseResult;
        CHECK_CHAIN_BREAK(parseResult);
        g_dcrMsgData = parseResult->data;
    } while (0);
    return g_msgParseResult;
}

void GuiDcrMsgOverview(lv_obj_t *parent, void *totalData)
{
    (void)totalData;
    if (g_dcrMsgData == NULL) {
        return;
    }

    lv_obj_set_size(parent, 408, 480);
    lv_obj_add_flag(parent, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(parent, LV_OBJ_FLAG_CLICKABLE);

    lv_obj_t *container = GuiCreateContainerWithParent(parent, 408, 480);
    lv_obj_add_flag(container, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(container, LV_OBJ_FLAG_CLICKABLE);

    lv_obj_t *last_view = NULL;

    if (g_dcrMsgData->network != NULL) {
        last_view = CreateTransactionItemView(container, _("Network"), g_dcrMsgData->network, last_view);
    }
    if (g_dcrMsgData->path != NULL) {
        last_view = CreateTransactionItemView(container, "Path", g_dcrMsgData->path, last_view);
    }
    if (g_dcrMsgData->address != NULL) {
        last_view = GuiDcrTextCard(container, _("Address"), g_dcrMsgData->address, WHITE_COLOR, last_view);
    }
    if (g_dcrMsgData->message != NULL) {
        const char *label = g_dcrMsgData->is_utf8 ? "Message" : "Message (Hex)";
        last_view = GuiDcrTextCard(container, label, g_dcrMsgData->message, ORANGE_COLOR, last_view);
    }
}

PtrT_TransactionCheckResult GuiGetDcrMsgCheckResult(void)
{
    void *data = DcrMsgUrData();
    char *dpub = ResolveDcrMsgAccountKey(data);
    return check_dcr_message(data, dpub);
}

UREncodeResult *GuiGetDcrMsgSignQrCodeData(void)
{
    void *data = DcrMsgUrData();
    return SignInternal(sign_dcr_message, data);
}

UREncodeResult *GuiGetDcrMsgSignUrDataUnlimited(void)
{
    void *data = DcrMsgUrData();
    return SignInternal(sign_dcr_message_unlimited, data);
}

void FreeDcrMsgMemory(void)
{
    CHECK_FREE_UR_RESULT(g_msgUrResult, false);
    CHECK_FREE_UR_RESULT(g_msgUrMultiResult, true);
    CHECK_FREE_DCR_MSG_PARSE_RESULT(g_msgParseResult);
    g_dcrMsgData = NULL;
}
