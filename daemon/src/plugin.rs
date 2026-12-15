//! A shared library opened at run time: a path, then the functions it exports.
//!
//! A library is never closed. Its threads outlive any caller's idea of "done", and unmapping code
//! they are running is a crash, so an opened library stays mapped for the life of the process.

use std::io;
use std::path::Path;

pub struct Plugin {
    #[cfg(unix)]
    handle: *mut libc::c_void,
}

// SAFETY: a handle names a mapped library; `dlsym` on it is thread-safe and it is never closed.
unsafe impl Send for Plugin {}
unsafe impl Sync for Plugin {}

#[cfg(unix)]
impl Plugin {
    /// Maps the library at `path` with every symbol resolved now, not at first call.
    pub fn open(path: &Path) -> io::Result<Plugin> {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL in the path"))?;
        // SAFETY: `name` is a NUL-terminated string that outlives the call.
        let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            return Err(io::Error::other(reason()));
        }
        Ok(Plugin { handle })
    }

    /// The function `name`, as the type `F`: an `extern "C" fn` pointer matching the export.
    ///
    /// # Safety
    /// `F` is the exact signature of the exported function.
    pub unsafe fn function<F: Copy>(&self, name: &str) -> io::Result<F> {
        assert_eq!(
            std::mem::size_of::<F>(),
            std::mem::size_of::<*mut libc::c_void>()
        );
        let symbol = std::ffi::CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL in the name"))?;
        let at = libc::dlsym(self.handle, symbol.as_ptr());
        if at.is_null() {
            return Err(io::Error::other(format!("{name}: {}", reason())));
        }
        Ok(std::mem::transmute_copy::<*mut libc::c_void, F>(&at))
    }
}

#[cfg(unix)]
fn reason() -> String {
    // SAFETY: `dlerror` returns NULL or a NUL-terminated string valid until the next dl call.
    let e = unsafe { libc::dlerror() };
    if e.is_null() {
        return "unknown error".into();
    }
    unsafe { std::ffi::CStr::from_ptr(e) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(not(unix))]
impl Plugin {
    pub fn open(_: &Path) -> io::Result<Plugin> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// # Safety
    /// `F` is the exact signature of the exported function.
    pub unsafe fn function<F: Copy>(&self, _: &str) -> io::Result<F> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_library_opens_and_gives_its_functions() {
        let libc_so = Plugin::open(Path::new("libc.so.6")).expect("libc opens");
        let getpid: extern "C" fn() -> i32 = unsafe { libc_so.function("getpid") }.unwrap();
        assert_eq!(getpid(), std::process::id() as i32);
    }

    #[test]
    fn a_missing_library_or_function_says_which() {
        let e = Plugin::open(Path::new("/no/such/libkai.so")).err().unwrap();
        assert!(e.to_string().contains("/no/such/libkai.so"), "{e}");
        let libc_so = Plugin::open(Path::new("libc.so.6")).unwrap();
        let e = unsafe { libc_so.function::<extern "C" fn()>("kai_not_a_function") }
            .err()
            .unwrap();
        assert!(e.to_string().starts_with("kai_not_a_function"), "{e}");
    }
}
