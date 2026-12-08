//! Notifications du magasin dynamique macOS, y compris les associations Wi-Fi.

use std::ffi::{c_char, c_void};
use std::ptr::{self, NonNull};

type CfRef = *const c_void;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(allocator: CfRef, string: *const c_char, encoding: u32) -> CfRef;
    fn CFArrayCreate(allocator: CfRef, values: *const CfRef, count: isize, callbacks: CfRef) -> CfRef;
    fn CFArrayGetCount(array: CfRef) -> isize;
    fn CFRelease(value: CfRef);
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: CfRef,
        name: CfRef,
        callback: Option<extern "C" fn(CfRef, CfRef, *mut c_void)>,
        context: CfRef,
    ) -> CfRef;
    fn SCDynamicStoreSetNotificationKeys(store: CfRef, keys: CfRef, patterns: CfRef) -> u8;
    fn SCDynamicStoreCopyNotifiedKeys(store: CfRef) -> CfRef;
}

struct OwnedCf(NonNull<c_void>);

impl OwnedCf {
    fn adopt(value: CfRef) -> Option<Self> {
        NonNull::new(value.cast_mut()).map(Self)
    }

    fn get(&self) -> CfRef {
        self.0.as_ptr()
    }
}

impl Drop for OwnedCf {
    fn drop(&mut self) {
        // SAFETY: adopt receives a retained object from a Core Foundation Create or Copy call.
        unsafe { CFRelease(self.get()) };
    }
}

#[derive(Default)]
pub struct NetworkWatch(Option<OwnedCf>);

impl NetworkWatch {
    fn subscribe() -> Option<OwnedCf> {
        const UTF8: u32 = 0x0800_0100;
        // SAFETY: both strings are nul-terminated; every object outlives the call that borrows it.
        // The array borrows the pattern only for registration, which copies the keys into configd.
        unsafe {
            let name = OwnedCf::adopt(CFStringCreateWithCString(ptr::null(), c"abdns".as_ptr(), UTF8))?;
            let pattern = OwnedCf::adopt(CFStringCreateWithCString(
                ptr::null(),
                c"^State:/Network/Interface/[^/]+/(AirPort|Link|IPv4|IPv6)$".as_ptr(),
                UTF8,
            ))?;
            let store = OwnedCf::adopt(SCDynamicStoreCreate(ptr::null(), name.get(), None, ptr::null()))?;
            let patterns = OwnedCf::adopt(CFArrayCreate(ptr::null(), &pattern.get(), 1, ptr::null()))?;
            (SCDynamicStoreSetNotificationKeys(store.get(), ptr::null(), patterns.get()) != 0).then_some(store)
        }
    }

    pub fn changed(&mut self) -> bool {
        let Some(store) = &self.0 else {
            self.0 = Self::subscribe();
            return self.0.is_some();
        };
        // SAFETY: the store is live, and a successful Copy returns an owned CFArray.
        let Some(keys) = OwnedCf::adopt(unsafe { SCDynamicStoreCopyNotifiedKeys(store.get()) }) else {
            self.0 = None;
            return true;
        };
        // SAFETY: keys is the CFArray returned above and still owned here.
        unsafe { CFArrayGetCount(keys.get()) > 0 }
    }
}
