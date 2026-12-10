//! Notifications du magasin dynamique macOS, y compris les associations Wi-Fi.

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr::{self, NonNull};

use super::NetworkEvent;

type CfRef = *const c_void;
const UTF8: u32 = 0x0800_0100;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(allocator: CfRef, string: *const c_char, encoding: u32) -> CfRef;
    fn CFArrayCreate(allocator: CfRef, values: *const CfRef, count: isize, callbacks: CfRef) -> CfRef;
    fn CFArrayGetCount(array: CfRef) -> isize;
    fn CFArrayGetValueAtIndex(array: CfRef, index: isize) -> CfRef;
    fn CFStringGetCString(string: CfRef, buffer: *mut c_char, size: isize, encoding: u32) -> u8;
    fn CFGetTypeID(value: CfRef) -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFDictionaryGetValue(dictionary: CfRef, key: CfRef) -> CfRef;
    fn CFDataGetTypeID() -> usize;
    fn CFDataGetLength(data: CfRef) -> isize;
    fn CFDataGetBytePtr(data: CfRef) -> *const u8;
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
    fn SCDynamicStoreCopyValue(store: CfRef, key: CfRef) -> CfRef;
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

    pub(crate) fn changed(&mut self, interface: Option<&str>) -> NetworkEvent {
        let Some(store) = &self.0 else {
            self.0 = Self::subscribe();
            return if self.0.is_some() { NetworkEvent::Link } else { NetworkEvent::None };
        };
        // SAFETY: the store is live, and Copy returns an owned array of CFStrings.
        let Some(keys) = OwnedCf::adopt(unsafe { SCDynamicStoreCopyNotifiedKeys(store.get()) }) else {
            self.0 = None;
            return NetworkEvent::Link;
        };
        // SAFETY: the array and indexed strings remain valid until keys is dropped.
        unsafe {
            let mut event = NetworkEvent::None;
            for index in 0..CFArrayGetCount(keys.get()) {
                let key = CFArrayGetValueAtIndex(keys.get(), index);
                let mut text = [0 as c_char; 256];
                let next = if CFStringGetCString(key, text.as_mut_ptr(), 256, UTF8) != 0 {
                    classify(CStr::from_ptr(text.as_ptr()).to_bytes(), interface)
                } else {
                    NetworkEvent::Link
                };
                event = event.max(next);
            }
            event
        }
    }

    pub(crate) fn wifi_identity(&self, interface: &str) -> Option<Vec<u8>> {
        let store = self.0.as_ref()?;
        let path = CString::new(format!("State:/Network/Interface/{interface}/AirPort")).ok()?;
        // SAFETY: path and CF objects outlive their uses. Check dynamic types before using
        // dictionary and data APIs. The SSID bytes are copied before the dictionary is released.
        unsafe {
            let key = OwnedCf::adopt(CFStringCreateWithCString(ptr::null(), path.as_ptr(), UTF8))?;
            let value = OwnedCf::adopt(SCDynamicStoreCopyValue(store.get(), key.get()))?;
            if CFGetTypeID(value.get()) != CFDictionaryGetTypeID() {
                return None;
            }
            let key = OwnedCf::adopt(CFStringCreateWithCString(ptr::null(), c"SSID".as_ptr(), UTF8))?;
            let ssid = CFDictionaryGetValue(value.get(), key.get());
            if ssid.is_null() || CFGetTypeID(ssid) != CFDataGetTypeID() {
                return None;
            }
            let size = usize::try_from(CFDataGetLength(ssid)).ok()?;
            let bytes = CFDataGetBytePtr(ssid);
            if !(1..=32).contains(&size) || bytes.is_null() {
                return None;
            }
            Some(std::slice::from_raw_parts(bytes, size).to_vec())
        }
    }
}

fn classify(key: &[u8], interface: Option<&str>) -> NetworkEvent {
    let Some(key) = std::str::from_utf8(key).ok().and_then(|key| key.strip_prefix("State:/Network/Interface/")) else {
        return NetworkEvent::Link;
    };
    let Some((device, property)) = key.split_once('/') else { return NetworkEvent::Link };
    match (interface == Some(device), property) {
        (true, "Link") => NetworkEvent::Link,
        (true, "AirPort") => NetworkEvent::Wifi,
        _ => NetworkEvent::Refresh,
    }
}
