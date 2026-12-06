//! Automatic Android alerts use the system notification panel.

use crate::system::AndroidNotification;

use super::{Controller, notice};

impl Controller {
    pub(super) fn android_notifications_changed(&self, on: bool) {
        self.change_prefs(|prefs| prefs.android_notifications = on);
        self.system().configure_notifications(on);
        self.refresh_android_notifications();
    }

    pub fn refresh_android_notifications(&self) {
        let system = self.system();
        let app = self.app();
        app.set_native_notifications_available(system.native_notifications());
        app.set_android_notifications_allowed(system.notifications_allowed());
        #[cfg(not(target_arch = "wasm32"))]
        self.notify_waiting_update();
    }

    pub(super) fn send_android_notification(&self, kind: AndroidNotification) -> bool {
        let enabled = self.state.borrow().prefs.android_notifications;
        enabled && self.system().post_notification(kind)
    }

    /// Android owns automatic alerts. Manual checks and action feedback stay in the app.
    pub(super) fn route_android_notification(&self, code: i32) -> bool {
        let kind = match code {
            notice::SYNCED => AndroidNotification::SyncChanges,
            notice::SYNC_KEY_RENEWED | notice::SYNC_REFUSED | notice::SYNC_UNREADABLE => {
                AndroidNotification::SyncProblem
            }
            notice::LEAKS_NEW => AndroidNotification::Leaks,
            _ => return false,
        };
        if !self.system().native_notifications() {
            return false;
        }
        self.send_android_notification(kind);
        true
    }
}
