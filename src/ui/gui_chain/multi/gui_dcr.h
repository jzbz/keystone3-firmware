#ifndef _GUI_DCR_H
#define _GUI_DCR_H

#include "rust.h"
#include "lvgl.h"

#define GUI_DCR_TX_TEMPLATE \
    "{\"name\":\"dcr_page\",\"type\":\"container\",\"pos\":[36,0],\"size\":[408,526],\"bg_opa\":0,\"children\":[{\"type\":\"custom_container\",\"bg_color\":0,\"bg_opa\":0,\"pos\":[0,12],\"custom_show_func\":\"GuiDcrTxOverview\"}]}"

#define GUI_DCR_MSG_TEMPLATE \
    "{\"name\":\"dcr_msg_page\",\"type\":\"container\",\"pos\":[36,0],\"size\":[408,526],\"bg_opa\":0,\"children\":[{\"type\":\"custom_container\",\"bg_color\":0,\"bg_opa\":0,\"pos\":[0,12],\"custom_show_func\":\"GuiDcrMsgOverview\"}]}"

void GuiSetDcrUrData(URParseResult *urResult, URParseMultiResult *urMultiResult, bool multi);
void *GuiGetDcrGUIData(void);
void GuiDcrTxOverview(lv_obj_t *parent, void *totalData);
PtrT_TransactionCheckResult GuiGetDcrCheckResult(void);
UREncodeResult *GuiGetDcrSignQrCodeData(void);
UREncodeResult *GuiGetDcrSignUrDataUnlimited(void);
void FreeDcrMemory(void);

void GuiSetDcrMsgUrData(URParseResult *urResult, URParseMultiResult *urMultiResult, bool multi);
void *GuiGetDcrMsgGUIData(void);
void GuiDcrMsgOverview(lv_obj_t *parent, void *totalData);
PtrT_TransactionCheckResult GuiGetDcrMsgCheckResult(void);
UREncodeResult *GuiGetDcrMsgSignQrCodeData(void);
UREncodeResult *GuiGetDcrMsgSignUrDataUnlimited(void);
void FreeDcrMsgMemory(void);

UREncodeResult *GuiGetDcrAccountsData(void);
UREncodeResult *GuiGetDcrDpubData(void);

#endif
