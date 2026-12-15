//! Kai, hosted by the daemon: the decision runtime answers `/v1/decisions`, `/v1/models` and
//! `/health` from threads of this process, so a machine runs one daemon and no Kai server beside it.
//!
//! The runtime is the shared library `libkai` (the `kai_serve` entry in its C ABI), opened when
//! `HANZO_KAI_LIB` names it. Without that, nothing is hosted and the daemon is unchanged.
//!
//! | variable | meaning | default |
//! |---|---|---|
//! | `HANZO_KAI_LIB` | path of `libkai.so` | hosting off |
//! | `HANZO_KAI_MODELS` | comma list of `id=checkpoint-dir` | required |
//! | `HANZO_KAI_DEVICE` | `cpu`, `cuda`, `rocm`, `vulkan` or `metal` | `cpu` |
//! | `HANZO_KAI_ADDR` | where it listens | `127.0.0.1:8082` |

use crate::plugin::Plugin;
use serde_json::json;
use std::ffi::{c_char, c_void, CStr, CString};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

type Serve = extern "C" fn(*const c_char) -> *mut c_void;
type Stop = unsafe extern "C" fn(*mut c_void);
type Error = extern "C" fn() -> *mut c_char;
type Free = unsafe extern "C" fn(*mut c_char);

#[derive(Debug, PartialEq)]
pub struct Config {
    pub lib: PathBuf,
    pub models: Vec<String>,
    pub device: String,
    pub addr: String,
}

impl Config {
    /// The hosting the environment asks for: `None` when it asks for none.
    pub fn from_env() -> io::Result<Option<Config>> {
        Config::read(|k| std::env::var(k).ok())
    }

    fn read(var: impl Fn(&str) -> Option<String>) -> io::Result<Option<Config>> {
        let get = |k: &str| {
            var(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let Some(lib) = get("HANZO_KAI_LIB") else {
            return Ok(None);
        };
        let models: Vec<String> = get("HANZO_KAI_MODELS")
            .iter()
            .flat_map(|m| m.split(','))
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
            .collect();
        if models.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HANZO_KAI_LIB is set but HANZO_KAI_MODELS names no model",
            ));
        }
        Ok(Some(Config {
            lib: lib.into(),
            models,
            device: get("HANZO_KAI_DEVICE").unwrap_or_else(|| "cpu".into()),
            addr: get("HANZO_KAI_ADDR").unwrap_or_else(|| "127.0.0.1:8082".into()),
        }))
    }

    fn json(&self) -> CString {
        let c = json!({"models": self.models, "device": self.device, "addr": self.addr});
        CString::new(c.to_string()).expect("JSON has no NUL")
    }
}

/// A running Kai server. Dropping it stops the server.
pub struct Kai {
    serving: *mut c_void,
    stop: Stop,
    _lib: Plugin,
}

// SAFETY: the handle is only passed to `kai_serve_stop`, once, from `Drop`.
unsafe impl Send for Kai {}

impl Kai {
    /// Loads the models and starts serving. Blocks while the weights load, so it runs on a thread
    /// of its own and not a runtime's: the runtime inside libkai must not start within another.
    pub fn start(config: &Config) -> io::Result<Kai> {
        let lib = Plugin::open(&config.lib)?;
        // SAFETY: these are the exact signatures of libkai's exports.
        let (serve, stop, error, free) = unsafe {
            (
                lib.function::<Serve>("kai_serve")?,
                lib.function::<Stop>("kai_serve_stop")?,
                lib.function::<Error>("kai_error")?,
                lib.function::<Free>("kai_free")?,
            )
        };
        let serving = serve(config.json().as_ptr());
        if serving.is_null() {
            let e = error();
            let why = if e.is_null() {
                "no reason given".to_string()
            } else {
                // SAFETY: `kai_error` returns a NUL-terminated string that `kai_free` releases.
                let s = unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned();
                unsafe { free(e) };
                s
            };
            return Err(io::Error::other(why));
        }
        Ok(Kai {
            serving,
            stop,
            _lib: lib,
        })
    }
}

impl Drop for Kai {
    fn drop(&mut self) {
        // SAFETY: `serving` came from `kai_serve` and is stopped here once.
        unsafe { (self.stop)(self.serving) };
    }
}

/// Hosts Kai for the life of the process, starting it again after a failure to start (a port the
/// last owner has not yet released, a checkpoint still being written). `stop` ends it.
pub fn host(config: Config, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("kai-host".into())
        .spawn(move || {
            let mut wait = Duration::from_secs(2);
            let running = loop {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                match Kai::start(&config) {
                    Ok(k) => {
                        eprintln!(
                            "hanzod kai: serving {} on {}",
                            config.models.join(","),
                            config.addr
                        );
                        break k;
                    }
                    Err(e) => {
                        eprintln!("hanzod kai: {e}; trying again in {}s", wait.as_secs());
                        std::thread::sleep(wait);
                        wait = (wait * 2).min(Duration::from_secs(30));
                    }
                }
            };
            while !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(250));
            }
            drop(running);
        })
        .expect("a thread starts")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn nothing_is_hosted_unless_the_library_is_named() {
        assert_eq!(Config::read(env(&[])).unwrap(), None);
        assert_eq!(
            Config::read(env(&[("HANZO_KAI_MODELS", "kai=/m/kai-2.0")])).unwrap(),
            None
        );
    }

    #[test]
    fn a_named_library_needs_models_and_has_defaults() {
        let lib = ("HANZO_KAI_LIB", "/opt/libkai.so");
        let e = Config::read(env(&[lib])).unwrap_err();
        assert!(e.to_string().contains("HANZO_KAI_MODELS"), "{e}");
        let c = Config::read(env(&[
            lib,
            (
                "HANZO_KAI_MODELS",
                " kai-2=/m/kai-2.0 , kai-1=/m/kai-1.14 ,",
            ),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(c.models, ["kai-2=/m/kai-2.0", "kai-1=/m/kai-1.14"]);
        assert_eq!(
            (c.device.as_str(), c.addr.as_str()),
            ("cpu", "127.0.0.1:8082")
        );
        let v: serde_json::Value = serde_json::from_str(c.json().to_str().unwrap()).unwrap();
        assert_eq!(v["addr"], "127.0.0.1:8082");
        assert_eq!(v["models"][1], "kai-1=/m/kai-1.14");
    }

    #[test]
    fn a_library_that_is_not_there_fails_to_start() {
        let c = Config {
            lib: "/no/such/libkai.so".into(),
            models: vec!["kai=/m".into()],
            device: "cpu".into(),
            addr: "127.0.0.1:0".into(),
        };
        let e = Kai::start(&c).err().expect("no library, no server");
        assert!(e.to_string().contains("/no/such/libkai.so"), "{e}");
    }
}
