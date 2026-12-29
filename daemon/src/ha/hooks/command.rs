// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzod ha-fence`: fence this machine's engines without a running daemon.

use super::fence_local;
use std::process::ExitCode;

pub const FENCE_USAGE: &str = "\
usage: hanzod ha-fence

Fence the engines this machine's HA hooks name, without a running daemon. Run it
when hanzod has stopped (the service's ExecStopPost) with the hooks' environment.";

/// Fences under this process's environment and says which engines confirmed it.
/// It fails when any did not.
pub fn run_fence() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("hanzod ha-fence: {e}");
            return ExitCode::from(2);
        }
    };
    ExitCode::from(rt.block_on(report(&|k| std::env::var(k).ok())))
}

/// The exit status of fencing under `env`.
async fn report(env: &dyn Fn(&str) -> Option<String>) -> u8 {
    let mut code = 0;
    for (service, fenced) in fence_local(env).await {
        match fenced {
            Ok(()) => println!("hanzod ha-fence: {service} fenced"),
            Err(e) => {
                eprintln!("hanzod ha-fence: {service} NOT CONFIRMED FENCED: {e}");
                code = 1;
            }
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_engine_that_is_not_confirmed_fenced_fails_the_command() {
        assert_eq!(report(&|_| None).await, 0, "nothing is named, nothing to fence");
        let d = tempfile::tempdir().unwrap();
        let (addr, _) = crate::ha::hooks::fixture::kv(true, 1).await;
        let path = |name: &str| d.path().join(name).display().to_string();
        let (token, fence) = (path("token"), path("fence"));
        let env = |engine: String| {
            let (token, fence) = (token.clone(), fence.clone());
            move |k: &str| match k {
                "HANZO_HA_KV_HOOK_URL" => Some("http://127.0.0.1:0".to_string()),
                "HANZO_HA_KV_HOOK_TOKEN_FILE" => Some(token.clone()),
                "HANZO_HA_NODE_ID" => Some("a".to_string()),
                "HANZO_HA_KV_FENCE_FILE" => Some(fence.clone()),
                "HANZO_HA_KV_ADDR" => Some(engine.clone()),
                _ => None,
            }
        };
        assert_eq!(report(&env(addr)).await, 0);
        assert_eq!(report(&env("127.0.0.1:1".into())).await, 1);
    }
}
