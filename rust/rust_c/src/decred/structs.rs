use alloc::vec::Vec;
use core::ptr::null_mut;

use app_decred::{
    DisplayItem, OpReturnDisplay, ParsedDcrMessage, ParsedDcrTx, TicketCommitmentDisplay,
};

use crate::common::ffi::VecFFI;
use crate::common::free::Free;
use crate::common::types::{Ptr, PtrString, PtrT};
use crate::common::utils::convert_c_char;
use crate::{free_ptr_with_type, free_str_ptr, free_vec, impl_c_ptr};

#[repr(C)]
pub struct DisplayDcrTxItem {
    pub address: PtrString,
    pub value: PtrString,
}

impl From<&DisplayItem> for DisplayDcrTxItem {
    fn from(item: &DisplayItem) -> Self {
        Self {
            address: convert_c_char(item.address.clone()),
            value: convert_c_char(item.value.clone()),
        }
    }
}

impl Free for DisplayDcrTxItem {
    unsafe fn free(&self) {
        free_str_ptr!(self.address);
        free_str_ptr!(self.value);
    }
}

#[repr(C)]
pub struct DisplayDcrTicketCommitment {
    pub address: PtrString,
    pub value: PtrString,
    pub fee_limits: PtrString,
    pub has_nonzero_fee_limits: bool,
}

impl From<&TicketCommitmentDisplay> for DisplayDcrTicketCommitment {
    fn from(item: &TicketCommitmentDisplay) -> Self {
        Self {
            address: convert_c_char(item.address.clone()),
            value: convert_c_char(item.value.clone()),
            fee_limits: convert_c_char(item.fee_limits.clone()),
            has_nonzero_fee_limits: item.has_nonzero_fee_limits,
        }
    }
}

impl Free for DisplayDcrTicketCommitment {
    unsafe fn free(&self) {
        free_str_ptr!(self.address);
        free_str_ptr!(self.value);
        free_str_ptr!(self.fee_limits);
    }
}

#[repr(C)]
pub struct DisplayDcrTextItem {
    pub text: PtrString,
    pub is_text: bool,
}

impl From<&OpReturnDisplay> for DisplayDcrTextItem {
    fn from(item: &OpReturnDisplay) -> Self {
        Self {
            text: convert_c_char(item.text.clone()),
            is_text: item.is_text,
        }
    }
}

impl Free for DisplayDcrTextItem {
    unsafe fn free(&self) {
        free_str_ptr!(self.text);
    }
}

#[repr(C)]
pub struct DisplayDcrTx {
    pub network: PtrString,
    pub account_label: PtrString,
    pub is_ticket_purchase: bool,
    pub total_send_value: PtrString,
    pub total_input_value: PtrString,
    pub total_output_value: PtrString,
    pub fee_value: PtrString,
    pub from: Ptr<VecFFI<DisplayDcrTxItem>>,
    pub to: Ptr<VecFFI<DisplayDcrTxItem>>,
    pub change: Ptr<VecFFI<DisplayDcrTxItem>>,
    pub op_returns: Ptr<VecFFI<DisplayDcrTextItem>>,
    pub ticket_price: PtrString,
    pub ticket_voting_address: PtrString,
    pub ticket_commitments: Ptr<VecFFI<DisplayDcrTicketCommitment>>,
    pub external_change_warning: PtrString,
    pub lock_time: PtrString,
    pub expiry: PtrString,
    pub has_nonfinal_sequence: bool,
}

impl_c_ptr!(DisplayDcrTx);

impl From<&ParsedDcrTx> for DisplayDcrTx {
    fn from(tx: &ParsedDcrTx) -> Self {
        let from: Vec<DisplayDcrTxItem> = tx.from.iter().map(DisplayDcrTxItem::from).collect();
        let to: Vec<DisplayDcrTxItem> = tx.to.iter().map(DisplayDcrTxItem::from).collect();
        let change: Vec<DisplayDcrTxItem> = tx.change.iter().map(DisplayDcrTxItem::from).collect();
        let op_returns: Vec<DisplayDcrTextItem> = tx
            .op_returns
            .iter()
            .map(DisplayDcrTextItem::from)
            .collect();
        let ticket_commitments: Vec<DisplayDcrTicketCommitment> = tx
            .ticket_commitments
            .iter()
            .map(DisplayDcrTicketCommitment::from)
            .collect();
        Self {
            network: convert_c_char(tx.network.clone()),
            account_label: convert_c_char(tx.account_label.clone()),
            is_ticket_purchase: tx.is_ticket_purchase,
            total_send_value: convert_c_char(tx.total_send_value.clone()),
            total_input_value: convert_c_char(tx.total_input_value.clone()),
            total_output_value: convert_c_char(tx.total_output_value.clone()),
            fee_value: convert_c_char(tx.fee_value.clone()),
            from: VecFFI::from(from).c_ptr(),
            to: VecFFI::from(to).c_ptr(),
            change: VecFFI::from(change).c_ptr(),
            op_returns: VecFFI::from(op_returns).c_ptr(),
            ticket_price: tx
                .ticket_price
                .as_ref()
                .map(|s| convert_c_char(s.clone()))
                .unwrap_or(null_mut()),
            ticket_voting_address: tx
                .ticket_voting_address
                .as_ref()
                .map(|s| convert_c_char(s.clone()))
                .unwrap_or(null_mut()),
            ticket_commitments: VecFFI::from(ticket_commitments).c_ptr(),
            external_change_warning: tx
                .external_change_warning
                .as_ref()
                .map(|s| convert_c_char(s.clone()))
                .unwrap_or(null_mut()),
            lock_time: tx
                .lock_time
                .as_ref()
                .map(|s| convert_c_char(s.clone()))
                .unwrap_or(null_mut()),
            expiry: tx
                .expiry
                .as_ref()
                .map(|s| convert_c_char(s.clone()))
                .unwrap_or(null_mut()),
            has_nonfinal_sequence: tx.has_nonfinal_sequence,
        }
    }
}

impl Free for DisplayDcrTx {
    unsafe fn free(&self) {
        free_str_ptr!(self.network);
        free_str_ptr!(self.account_label);
        free_str_ptr!(self.total_send_value);
        free_str_ptr!(self.total_input_value);
        free_str_ptr!(self.total_output_value);
        free_str_ptr!(self.fee_value);
        free_vec!(self.from);
        free_vec!(self.to);
        free_vec!(self.change);
        free_vec!(self.op_returns);
        free_str_ptr!(self.ticket_price);
        free_str_ptr!(self.ticket_voting_address);
        free_vec!(self.ticket_commitments);
        free_str_ptr!(self.external_change_warning);
        free_str_ptr!(self.lock_time);
        free_str_ptr!(self.expiry);
    }
}

#[repr(C)]
pub struct DisplayDcrMessage {
    pub network: PtrString,
    pub path: PtrString,
    pub address: PtrString,
    pub message: PtrString,
    pub is_utf8: bool,
}

impl_c_ptr!(DisplayDcrMessage);

impl From<&ParsedDcrMessage> for DisplayDcrMessage {
    fn from(msg: &ParsedDcrMessage) -> Self {
        Self {
            network: convert_c_char(msg.network.clone()),
            path: convert_c_char(msg.path.clone()),
            address: convert_c_char(msg.address.clone()),
            message: convert_c_char(msg.message.clone()),
            is_utf8: msg.is_utf8,
        }
    }
}

impl Free for DisplayDcrMessage {
    unsafe fn free(&self) {
        free_str_ptr!(self.network);
        free_str_ptr!(self.path);
        free_str_ptr!(self.address);
        free_str_ptr!(self.message);
    }
}
