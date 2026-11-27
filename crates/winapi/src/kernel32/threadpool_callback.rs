//! Deferred cleanup associated with a running guest thread pool callback.

use std::cell::RefCell;

struct Callback {
    instance: usize,
    module: Option<usize>,
}

thread_local! {
    static ACTIVE: RefCell<Vec<Callback>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn invoke(instance: usize, callback: impl FnOnce()) {
    ACTIVE.with(|active| {
        active.borrow_mut().push(Callback {
            instance,
            module: None,
        });
    });
    callback();
    let finished = ACTIVE.with(|active| active.borrow_mut().pop().unwrap());
    if let Some(module) = finished.module {
        super::FreeLibrary(module);
    }
}

pub(crate) extern "win64" fn FreeLibraryWhenCallbackReturns(instance: usize, module: usize) {
    if module == 0 {
        return;
    }
    ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        if let Some(callback) = active.last_mut().filter(|callback| callback.instance == instance) {
            callback.module.get_or_insert(module);
        }
    });
}
