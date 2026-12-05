//! Changes the menu bar in place, which, unlike setting new menus, leaves an open menu open.

use objc2::MainThreadMarker;
use objc2_app_kit::NSApplication;
use objc2_foundation::NSString;

/// Retitles the app menu's item just before the one titled `next`.
pub fn retitle_app_menu_item_before(next: &str, title: &str) {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let Some(menu) = NSApplication::sharedApplication(mtm)
        .mainMenu()
        .and_then(|bar| bar.itemAtIndex(0))
        .and_then(|item| item.submenu())
    else {
        return;
    };
    let Some(next) = menu.itemWithTitle(&NSString::from_str(next)) else {
        return;
    };
    let index = menu.indexOfItem(&next);
    if index > 0
        && let Some(item) = menu.itemAtIndex(index - 1)
    {
        item.setTitle(&NSString::from_str(title));
    }
}
