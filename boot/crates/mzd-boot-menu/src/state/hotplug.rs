// SPDX-License-Identifier: GPL-3.0-or-later
//! Live USB bundle and removable scratch media hotplug handlers with logical focus preservation
//! and post-mutation Commander Push inhibit guarding.

#![forbid(unsafe_code)]

use super::machine::MenuState;
use super::types::{MenuAction, ReturnScreen, ScratchMedia, Screen, UsbBundleInfo};
use std::time::Instant;

impl MenuState {
    pub(super) fn handle_scratch_media_changed(
        &mut self,
        media: Option<ScratchMedia>,
    ) -> MenuAction {
        self.scratch_media = media;
        if media.is_some() {
            self.scratch_issue = None;
        }
        if let Screen::ConfirmUninstall { focus, return_to } = &self.screen {
            if !self.uninstall_ready() && *focus > 0 {
                let return_to = *return_to;
                // Immediately clamp focus back to Cancel if scratch drive is unplugged.
                self.screen = Screen::ConfirmUninstall {
                    focus: 0,
                    return_to,
                };
            }
        }
        MenuAction::None
    }

    pub(super) fn handle_usb_inserted(&mut self, info: UsbBundleInfo, now: Instant) -> MenuAction {
        let usb_changed = self.usb.as_ref() != Some(&info);
        let prev_item = self.focused_main_item();
        let prev_items = self.main_menu_items();
        self.usb = Some(info);
        // Intentionally only transition from `Main` -> `MainWithUsb`; `Recovery` keeps
        // its 12s auto-rescue countdown active so a forgotten USB stick cannot disarm
        // automatic crash-loop fallback to Mazda Connect.
        // Preserve cursor focus strictly by logical `MainMenuItem` identity (never jumping from
        // `BootInstalled` onto `TryUsb` or `InstallUsb`), and arm the press-inhibit guard whenever
        // visible USB items or the active USB bundle target mutate.
        match &self.screen {
            Screen::Main { .. } | Screen::MainWithUsb { .. } => {
                self.screen = Screen::MainWithUsb { focus: 0 };
                let restored = prev_item
                    .and_then(|item| self.focus_index_for_main_item(item))
                    .unwrap_or(0);
                self.screen = Screen::MainWithUsb { focus: restored };
                if usb_changed || self.main_menu_items() != prev_items {
                    self.arm_usb_press_inhibit(now);
                }
            }
            Screen::ConfirmInstall { focus, return_to } => {
                let focus = *focus;
                let return_to = *return_to;
                let max_idx = self.row_count().saturating_sub(1);
                if usb_changed || focus > max_idx {
                    // Different USB bundle arrived under an open install confirmation: reset focus
                    // safely to Cancel (0) and arm press-inhibit so a pending OK cannot confirm
                    // the newly inserted drive.
                    self.screen = Screen::ConfirmInstall {
                        focus: 0,
                        return_to,
                    };
                    self.arm_usb_press_inhibit(now);
                }
            }
            Screen::ParkedPopup { focus } => {
                let focus = *focus;
                let max_idx = self.row_count().saturating_sub(1);
                if usb_changed || focus > max_idx {
                    self.screen = Screen::ParkedPopup { focus: 0 };
                    self.arm_usb_press_inhibit(now);
                }
            }
            _ => {}
        }
        MenuAction::None
    }

    pub(super) fn handle_usb_removed(&mut self, now: Instant) -> MenuAction {
        let had_usb = self.usb.is_some();
        let prev_item = self.focused_main_item();
        let prev_items = self.main_menu_items();
        self.usb = None;
        match &self.screen {
            Screen::MainWithUsb { .. } => {
                self.screen = Screen::Main { focus: 0 };
                // Preserve exact logical item when focused on a non-USB row; fall back safely to
                // `BootInstalled` (index 0) when the highlighted USB row disappears.
                let restored = prev_item
                    .and_then(|item| self.focus_index_for_main_item(item))
                    .unwrap_or(0);
                self.screen = Screen::Main { focus: restored };
                if had_usb || self.main_menu_items() != prev_items {
                    self.arm_usb_press_inhibit(now);
                }
                MenuAction::None
            }
            Screen::ConfirmInstall { return_to, .. } => {
                if *return_to == ReturnScreen::ParkedPopup {
                    MenuAction::Preempted
                } else {
                    self.screen = Screen::Main { focus: 0 };
                    self.arm_usb_press_inhibit(now);
                    MenuAction::None
                }
            }
            Screen::ParkedPopup { .. } => MenuAction::Preempted,
            _ => MenuAction::None,
        }
    }
}
