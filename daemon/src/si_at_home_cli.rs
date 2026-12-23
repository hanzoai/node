// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzod si-at-home` CLI subcommand and pure-binary ZAP v2 socket daemon.
//!
//! Supports every flag passed by `hanzo-si-at-home.service` (`hanzoai/os/node/si-at-home.nix`),
//! pins the verified Hanzo Mainnet (`36963`) `PouiSettlement` CREATE2 contract address,
//! auto-binds public payout wallets from systemd `LoadCredential` files without ever logging
//! secret material, and serves pure binary ZAP v2 frames (`0x50..=0x5B`, 4-byte BE length prefix)
//! over `<zap_socket>` (Unix domain socket, mode `0600`) with zero JSON/HTTP on the wire.

#![deny(warnings)]

use crate::paths;
use crate::si_at_home::{
    validate_wallet_address, GpuBackend, HardwareClass, HardwareProbe, ModelTier,
    SiAtHomeNodeProfile, WorkClass, BC250_GDDR6_BANDWIDTH_GBPS, MAINNET_RELAY_ENDPOINT,
    POUI_SETTLEMENT_MAINNET_ADDRESS, POUI_SETTLEMENT_MAINNET_CHAIN_ID,
};
use crate::si_at_home_api::{detect_default_hardware_probe, SiAtHomeService};
use crate::si_at_home_zap;
use serde::Deserialize;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use tokio::sync::oneshot;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};

/// Default loopback bind address for the private local OpenAI-compatible AI API.
pub const DEFAULT_LOCAL_API_BIND: &str = "127.0.0.1:36900";

const USAGE: &str = "\
usage: hanzod si-at-home [OPTIONS]

Run the Hanzo SI @ Home node daemon over pure binary ZAP v2 (0x50..=0x5B),
or inspect auto-tuned status / wallet pairing URI.

Options:
  --config <path>                Optional JSON config file (overridden by CLI flags)
  --data-dir <path>              Persistent state directory (default: hanzod data dir)
  --profile <auto|bc250|rog-ally-x|gaming-pc>
                                 Hardware profile hint (default: auto)
  --model-tier <auto|zen7-nano|zen7-mini|zen7-35b-a3b>
                                 Model tier override (default: auto)
  --local-api-bind <addr>        Local private API bind address (default: 127.0.0.1:36900)
  --mainnet-url <url>            Outbound-only Mainnet relay URL
  --engine-bin <path>            Path to hanzo-engine binary
  --work-classes <csv>           Comma-separated PoUI work classes
                                 (inference,rlvr-rollout,blind-eval,nullspace-delta)
  --only-on-ac                   Pause mining when not connected to AC mains power
  --pause-on-game-process        Yield GPU immediately (<1s) when a game launches
  --wallet-address-file <path>   File containing public payout wallet address (LoadCredential)
  --settlement-contract <0x...>  PouiSettlement contract address
                                 (default: 0xc591B82e48bFeCC1c649925FCD11ae90018fd66F)
  --zap-socket <path>            Pure binary ZAP Unix socket path
                                 (default: <data-dir>/hanzod.zap.sock)
  --status                       Print auto-tuned profile, settlement metadata, and exit 0
  --print-qr                     Print hanzo://si-at-home/bind?... pairing URI and exit 0
  -h, --help                     Print this help message and exit 0";

#[cfg(unix)]
static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Hardware profile hint accepted by `--profile` / JSON `profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileHint {
    Auto,
    Bc250,
    RogAllyX,
    GamingPc,
}

impl ProfileHint {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "auto" => Ok(Self::Auto),
            "bc250" => Ok(Self::Bc250),
            "rog-ally-x" => Ok(Self::RogAllyX),
            "gaming-pc" => Ok(Self::GamingPc),
            other => Err(format!(
                "invalid --profile '{other}': expected one of auto, bc250, rog-ally-x, gaming-pc"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Bc250 => "bc250",
            Self::RogAllyX => "rog-ally-x",
            Self::GamingPc => "gaming-pc",
        }
    }
}

/// Model tier override accepted by `--model-tier` / JSON `modelTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelTierHint {
    Auto,
    Zen7Nano,
    Zen7Mini,
    Zen7_35bA3b,
}

impl ModelTierHint {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "auto" => Ok(Self::Auto),
            "zen7-nano" => Ok(Self::Zen7Nano),
            "zen7-mini" => Ok(Self::Zen7Mini),
            "zen7-35b-a3b" => Ok(Self::Zen7_35bA3b),
            other => Err(format!(
                "invalid --model-tier '{other}': expected one of auto, zen7-nano, zen7-mini, zen7-35b-a3b"
            )),
        }
    }
}

/// Execution mode selected for `hanzod si-at-home`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiAtHomeMode {
    Daemon,
    Status,
    PrintQr,
    Help,
}

/// Resolved configuration for `hanzod si-at-home` after merging defaults, optional `--config`
/// JSON, and explicit CLI flags (CLI flags take precedence over config file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiAtHomeCliConfig {
    pub mode: SiAtHomeMode,
    pub config_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub profile: ProfileHint,
    pub model_tier: ModelTierHint,
    pub local_api_bind: String,
    pub mainnet_url: String,
    pub engine_bin: Option<PathBuf>,
    pub work_classes: Vec<WorkClass>,
    pub only_on_ac: bool,
    pub pause_on_game_process: bool,
    pub wallet_address_file: Option<PathBuf>,
    pub settlement_contract: String,
    pub zap_socket: PathBuf,
    pub power_limit_watts: Option<u16>,
    pub node_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct SiAtHomeFileConfig {
    profile: Option<String>,
    #[serde(alias = "mainnetUrl")]
    mainnet_url: Option<String>,
    #[serde(alias = "workClasses")]
    work_classes: Option<Vec<String>>,
    #[serde(alias = "modelTier")]
    model_tier: Option<String>,
    #[serde(alias = "localApiBind")]
    local_api_bind: Option<String>,
    #[serde(alias = "onlyWhenOnAC", alias = "only_on_ac")]
    only_when_on_ac: Option<bool>,
    #[serde(alias = "pauseOnGameProcess")]
    pause_on_game_process: Option<bool>,
    #[serde(alias = "dataDir")]
    data_dir: Option<PathBuf>,
    #[serde(alias = "engineBin")]
    engine_bin: Option<PathBuf>,
    #[serde(alias = "walletAddressFile")]
    wallet_address_file: Option<PathBuf>,
    #[serde(alias = "settlementContract")]
    settlement_contract: Option<String>,
    #[serde(alias = "zapSocket")]
    zap_socket: Option<PathBuf>,
    #[serde(alias = "powerLimitWatts")]
    power_limit_watts: Option<u16>,
    #[serde(alias = "nodeId")]
    node_id: Option<String>,
}

#[derive(Default)]
struct RawCliOverrides {
    help: bool,
    status: bool,
    print_qr: bool,
    config_path: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    profile: Option<ProfileHint>,
    model_tier: Option<ModelTierHint>,
    local_api_bind: Option<String>,
    mainnet_url: Option<String>,
    engine_bin: Option<PathBuf>,
    work_classes: Option<Vec<WorkClass>>,
    only_on_ac: bool,
    pause_on_game_process: bool,
    wallet_address_file: Option<PathBuf>,
    settlement_contract: Option<String>,
    zap_socket: Option<PathBuf>,
}

/// Entry point invoked from `main.rs` for `hanzod si-at-home <args...>`.
pub fn run(args: &[String]) -> i32 {
    let cfg = match parse_args(args) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("hanzod si-at-home: {msg}");
            return 2;
        }
    };

    match cfg.mode {
        SiAtHomeMode::Help => {
            println!("{USAGE}");
            0
        }
        SiAtHomeMode::Status => match init_service(&cfg) {
            Ok((svc, node_id)) => {
                println!("{}", format_status(&cfg, &svc, &node_id));
                0
            }
            Err(msg) => {
                eprintln!("hanzod si-at-home: {msg}");
                1
            }
        },
        SiAtHomeMode::PrintQr => match init_service(&cfg) {
            Ok((svc, node_id)) => {
                let snap = svc.status_snapshot();
                println!(
                    "{}",
                    format_pairing_uri(
                        &node_id,
                        snap.bound_wallet.as_deref(),
                        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
                        &cfg.settlement_contract,
                    )
                );
                0
            }
            Err(msg) => {
                eprintln!("hanzod si-at-home: {msg}");
                1
            }
        },
        SiAtHomeMode::Daemon => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("hanzod si-at-home: failed to build tokio runtime: {e}");
                    return 2;
                }
            };
            match rt.block_on(run_daemon(cfg)) {
                Ok(()) => 0,
                Err(msg) => {
                    eprintln!("hanzod si-at-home: {msg}");
                    1
                }
            }
        }
    }
}

/// Parse CLI arguments and optionally merge `--config <path>` JSON (CLI flags always win).
/// Fail-closed on any unknown flag, missing argument value, or invalid option value.
pub fn parse_args(args: &[String]) -> Result<SiAtHomeCliConfig, String> {
    let mut cli = RawCliOverrides::default();
    let mut i = 0usize;

    while i < args.len() {
        let raw = args[i].as_str();
        let (flag, inline_val) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };

        let mut take_val = |flag_name: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                if v.is_empty() {
                    return Err(format!("{flag_name} requires a non-empty value"));
                }
                return Ok(v.to_string());
            }
            i += 1;
            let Some(v) = args.get(i) else {
                return Err(format!("{flag_name} requires a value"));
            };
            if v.is_empty() {
                return Err(format!("{flag_name} requires a non-empty value"));
            }
            Ok(v.clone())
        };

        let reject_inline = |flag_name: &str| -> Result<(), String> {
            if inline_val.is_some() {
                return Err(format!("{flag_name} does not accept a value"));
            }
            Ok(())
        };

        match flag {
            "-h" | "--help" => {
                reject_inline(flag)?;
                cli.help = true;
            }
            "--status" => {
                reject_inline(flag)?;
                cli.status = true;
            }
            "--print-qr" => {
                reject_inline(flag)?;
                cli.print_qr = true;
            }
            "--only-on-ac" => {
                reject_inline(flag)?;
                cli.only_on_ac = true;
            }
            "--pause-on-game-process" => {
                reject_inline(flag)?;
                cli.pause_on_game_process = true;
            }
            "--config" => {
                cli.config_path = Some(PathBuf::from(take_val(flag)?));
            }
            "--data-dir" => {
                cli.data_dir = Some(PathBuf::from(take_val(flag)?));
            }
            "--profile" => {
                let v = take_val(flag)?;
                cli.profile = Some(ProfileHint::parse(&v)?);
            }
            "--model-tier" => {
                let v = take_val(flag)?;
                cli.model_tier = Some(ModelTierHint::parse(&v)?);
            }
            "--local-api-bind" => {
                let v = take_val(flag)?;
                cli.local_api_bind = Some(validate_local_api_bind(&v)?);
            }
            "--mainnet-url" => {
                let v = take_val(flag)?;
                cli.mainnet_url = Some(validate_mainnet_url(&v)?);
            }
            "--engine-bin" => {
                cli.engine_bin = Some(PathBuf::from(take_val(flag)?));
            }
            "--work-classes" => {
                let v = take_val(flag)?;
                cli.work_classes = Some(parse_work_classes_csv(&v)?);
            }
            "--wallet-address-file" => {
                cli.wallet_address_file = Some(PathBuf::from(take_val(flag)?));
            }
            "--settlement-contract" => {
                let v = take_val(flag)?;
                cli.settlement_contract = Some(validate_settlement_contract(&v)?);
            }
            "--zap-socket" => {
                cli.zap_socket = Some(PathBuf::from(take_val(flag)?));
            }
            other => {
                return Err(format!("unknown flag or argument '{other}' (run with --help)"));
            }
        }
        i += 1;
    }

    if cli.help {
        let data_dir = cli.data_dir.unwrap_or_else(paths::data);
        let zap_socket = cli
            .zap_socket
            .unwrap_or_else(|| data_dir.join("hanzod.zap.sock"));
        return Ok(SiAtHomeCliConfig {
            mode: SiAtHomeMode::Help,
            config_path: cli.config_path,
            data_dir,
            profile: cli.profile.unwrap_or(ProfileHint::Auto),
            model_tier: cli.model_tier.unwrap_or(ModelTierHint::Auto),
            local_api_bind: cli
                .local_api_bind
                .unwrap_or_else(|| DEFAULT_LOCAL_API_BIND.to_string()),
            mainnet_url: cli
                .mainnet_url
                .unwrap_or_else(|| MAINNET_RELAY_ENDPOINT.to_string()),
            engine_bin: cli.engine_bin,
            work_classes: cli
                .work_classes
                .unwrap_or_else(WorkClass::default_open_classes),
            only_on_ac: cli.only_on_ac,
            pause_on_game_process: cli.pause_on_game_process,
            wallet_address_file: cli.wallet_address_file,
            settlement_contract: cli
                .settlement_contract
                .unwrap_or_else(|| POUI_SETTLEMENT_MAINNET_ADDRESS.to_string()),
            zap_socket,
            power_limit_watts: None,
            node_id: None,
        });
    }

    if cli.status && cli.print_qr {
        return Err("--status and --print-qr are mutually exclusive".to_string());
    }

    let file_cfg = match &cli.config_path {
        Some(path) => load_config_file(path)?,
        None => SiAtHomeFileConfig::default(),
    };

    let data_dir = cli
        .data_dir
        .or(file_cfg.data_dir)
        .unwrap_or_else(paths::data);

    let profile = match cli.profile {
        Some(p) => p,
        None => match file_cfg.profile.as_deref() {
            Some(raw) => ProfileHint::parse(raw)?,
            None => ProfileHint::Auto,
        },
    };

    let model_tier = match cli.model_tier {
        Some(t) => t,
        None => match file_cfg.model_tier.as_deref() {
            Some(raw) => ModelTierHint::parse(raw)?,
            None => ModelTierHint::Auto,
        },
    };

    let local_api_bind = match cli.local_api_bind {
        Some(addr) => addr,
        None => match file_cfg.local_api_bind.as_deref() {
            Some(raw) => validate_local_api_bind(raw)?,
            None => DEFAULT_LOCAL_API_BIND.to_string(),
        },
    };

    let mainnet_url = match cli.mainnet_url {
        Some(url) => url,
        None => match file_cfg.mainnet_url.as_deref() {
            Some(raw) => validate_mainnet_url(raw)?,
            None => MAINNET_RELAY_ENDPOINT.to_string(),
        },
    };

    let engine_bin = cli.engine_bin.or(file_cfg.engine_bin);

    let work_classes = match cli.work_classes {
        Some(classes) => classes,
        None => match file_cfg.work_classes {
            Some(raw_list) => parse_work_classes_list(&raw_list)?,
            None => WorkClass::default_open_classes(),
        },
    };

    let only_on_ac = cli.only_on_ac || file_cfg.only_when_on_ac.unwrap_or(false);
    let pause_on_game_process =
        cli.pause_on_game_process || file_cfg.pause_on_game_process.unwrap_or(true);

    let wallet_address_file = cli.wallet_address_file.or(file_cfg.wallet_address_file);

    let settlement_contract = match cli.settlement_contract {
        Some(addr) => addr,
        None => match file_cfg.settlement_contract.as_deref() {
            Some(raw) => validate_settlement_contract(raw)?,
            None => POUI_SETTLEMENT_MAINNET_ADDRESS.to_string(),
        },
    };

    let zap_socket = cli
        .zap_socket
        .or(file_cfg.zap_socket)
        .unwrap_or_else(|| data_dir.join("hanzod.zap.sock"));

    let mode = if cli.status {
        SiAtHomeMode::Status
    } else if cli.print_qr {
        SiAtHomeMode::PrintQr
    } else {
        SiAtHomeMode::Daemon
    };

    Ok(SiAtHomeCliConfig {
        mode,
        config_path: cli.config_path,
        data_dir,
        profile,
        model_tier,
        local_api_bind,
        mainnet_url,
        engine_bin,
        work_classes,
        only_on_ac,
        pause_on_game_process,
        wallet_address_file,
        settlement_contract,
        zap_socket,
        power_limit_watts: file_cfg.power_limit_watts,
        node_id: file_cfg.node_id,
    })
}

fn load_config_file(path: &Path) -> Result<SiAtHomeFileConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read --config {}: {e}", path.display()))?;
    serde_json::from_str::<SiAtHomeFileConfig>(&raw)
        .map_err(|e| format!("invalid JSON in --config {}: {e}", path.display()))
}

fn parse_work_class(token: &str) -> Result<WorkClass, String> {
    match token.trim() {
        "inference" | "open-inference" | "open_inference" => Ok(WorkClass::OpenInference),
        "rlvr-rollout" | "rlvr-rollout-verify" | "rlvr_rollout_verify" => {
            Ok(WorkClass::RlvrRolloutVerify)
        }
        "blind-eval" | "blind_eval" => Ok(WorkClass::BlindEval),
        "nullspace-delta" | "nullspace-delta-step" | "nullspace_delta_step" => {
            Ok(WorkClass::NullspaceDeltaStep)
        }
        other => Err(format!(
            "invalid work class '{other}': expected inference, rlvr-rollout, blind-eval, or nullspace-delta"
        )),
    }
}

fn parse_work_classes_csv(raw: &str) -> Result<Vec<WorkClass>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--work-classes requires at least one work class".to_string());
    }
    let tokens: Vec<String> = trimmed.split(',').map(|s| s.trim().to_string()).collect();
    if tokens.iter().any(|t| t.is_empty()) {
        return Err("--work-classes contains an empty entry".to_string());
    }
    parse_work_classes_list(&tokens)
}

fn parse_work_classes_list(raw_list: &[String]) -> Result<Vec<WorkClass>, String> {
    let mut out = Vec::with_capacity(raw_list.len());
    for token in raw_list {
        let wc = parse_work_class(token)?;
        if !out.contains(&wc) {
            out.push(wc);
        }
    }
    Ok(out)
}

fn validate_local_api_bind(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    trimmed
        .parse::<SocketAddr>()
        .map(|addr| addr.to_string())
        .map_err(|_| {
            format!("invalid --local-api-bind '{trimmed}': expected host:port socket address")
        })
}

fn validate_mainnet_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("invalid --mainnet-url: must be a non-empty URL without whitespace".to_string());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| {
            format!("invalid --mainnet-url '{trimmed}': must start with https:// or http://")
        })?;
    if rest.is_empty() || rest.starts_with('/') {
        return Err(format!("invalid --mainnet-url '{trimmed}': missing host"));
    }
    Ok(trimmed.to_string())
}

fn validate_settlement_contract(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some(hex_part) = trimmed.strip_prefix("0x") else {
        return Err(format!(
            "invalid --settlement-contract '{trimmed}': must be a 0x-prefixed 20-byte EVM address"
        ));
    };
    if hex_part.len() != 40 || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid --settlement-contract '{trimmed}': must be 0x followed by 40 hex characters"
        ));
    }
    if hex_part.bytes().all(|b| b == b'0') {
        return Err(
            "invalid --settlement-contract: zero address is not allowed (fail-closed)".to_string(),
        );
    }
    Ok(trimmed.to_string())
}

/// Read and strictly validate a public payout wallet address from a runtime file
/// (e.g. systemd `LoadCredential`). Never echoes raw invalid contents in errors so
/// accidentally supplied private keys can never leak to logs.
pub fn read_wallet_address_file(path: &Path) -> Result<String, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read --wallet-address-file {}: {e}", path.display()))?;
    let trimmed = content.trim();
    validate_wallet_address(trimmed).map_err(|_| {
        format!(
            "wallet address file {} does not contain a valid public payout address (refusing to start)",
            path.display()
        )
    })?;
    Ok(trimmed.to_string())
}

/// Build the auto-tuned [`SiAtHomeNodeProfile`] with explicit CLI/config overrides applied.
pub fn build_profile(cfg: &SiAtHomeCliConfig) -> SiAtHomeNodeProfile {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get().min(usize::from(u16::MAX)) as u16)
        .unwrap_or(8);

    let probe = match cfg.profile {
        ProfileHint::Auto => detect_default_hardware_probe(),
        ProfileHint::Bc250 => HardwareProbe {
            hardware_class: HardwareClass::Bc250Ps5Apu,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 16 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: BC250_GDDR6_BANDWIDTH_GBPS,
            nvme_mmap_supported: true,
            cpu_cores,
            has_battery: false,
        },
        ProfileHint::RogAllyX => HardwareProbe {
            hardware_class: HardwareClass::RogXboxAllyX,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 24 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 120,
            nvme_mmap_supported: true,
            cpu_cores,
            has_battery: true,
        },
        ProfileHint::GamingPc => HardwareProbe {
            hardware_class: HardwareClass::GamingPcDiscrete,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 32 * 1024,
            vram_mib: 24 * 1024,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 500,
            nvme_mmap_supported: true,
            cpu_cores,
            has_battery: false,
        },
    };

    let mut profile = SiAtHomeNodeProfile::auto_tune(&probe);
    match cfg.model_tier {
        ModelTierHint::Auto => {}
        ModelTierHint::Zen7Nano => profile.model_tier = ModelTier::Zen7Nano,
        ModelTierHint::Zen7Mini => profile.model_tier = ModelTier::Zen7Mini,
        ModelTierHint::Zen7_35bA3b => profile.model_tier = ModelTier::Zen7_35bA3b,
    }
    if cfg.only_on_ac {
        profile.ac_power_required = true;
    }
    profile.transport.relay_endpoint = cfg.mainnet_url.clone();
    profile.work_classes = cfg.work_classes.clone();
    profile
}

/// Initialize `SiAtHomeService` rooted at `cfg.data_dir` and auto-bind the wallet if
/// `--wallet-address-file` was provided (fail-closed if unreadable or invalid).
pub fn init_service(cfg: &SiAtHomeCliConfig) -> Result<(Arc<SiAtHomeService>, String), String> {
    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| {
        format!(
            "failed to create data directory {}: {e}",
            cfg.data_dir.display()
        )
    })?;
    let profile = build_profile(cfg);
    let svc = Arc::new(SiAtHomeService::with_profile(cfg.data_dir.clone(), profile));
    let node_id = resolve_node_id(&svc, cfg.node_id.as_deref())?;

    if let Some(wallet_file) = &cfg.wallet_address_file {
        let public_wallet = read_wallet_address_file(wallet_file)?;
        svc.bind_wallet_direct(&node_id, &public_wallet)
            .map_err(|e| format!("failed to auto-bind wallet: {}", e.message))?;
    }

    Ok((svc, node_id))
}

fn resolve_node_id(svc: &SiAtHomeService, configured: Option<&str>) -> Result<String, String> {
    if let Some(id) = configured {
        let trimmed = id.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err("invalid configured node_id: expected 1-128 chars of [A-Za-z0-9._-]".into());
        }
        return Ok(trimmed.to_string());
    }

    if let Some(existing) = svc.status_snapshot().node_id {
        return Ok(existing);
    }

    Ok(default_host_node_id())
}

fn default_host_node_id() -> String {
    let raw = read_hostname().unwrap_or_else(|| "si-at-home-node".to_string());
    let sanitized: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .take(128)
        .collect();
    if sanitized.is_empty() {
        "si-at-home-node".to_string()
    } else {
        sanitized
    }
}

fn read_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: `gethostname` writes at most `buf.len()` bytes into `buf`.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(s) = std::str::from_utf8(&buf[..end]) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Format the canonical SI @ Home wallet pairing URI with Hanzo Mainnet (`36963`)
/// settlement contract metadata.
pub fn format_pairing_uri(
    node_id: &str,
    wallet: Option<&str>,
    chain_id: u64,
    settlement_contract: &str,
) -> String {
    match wallet {
        Some(w) if !w.is_empty() => format!(
            "hanzo://si-at-home/bind?node={node_id}&wallet={w}&chain={chain_id}&contract={settlement_contract}"
        ),
        _ => format!(
            "hanzo://si-at-home/bind?node={node_id}&chain={chain_id}&contract={settlement_contract}"
        ),
    }
}

/// Format the human-readable `--status` output.
pub fn format_status(cfg: &SiAtHomeCliConfig, svc: &SiAtHomeService, node_id: &str) -> String {
    let snap = svc.status_snapshot();
    let pairing_uri = format_pairing_uri(
        node_id,
        snap.bound_wallet.as_deref(),
        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
        &cfg.settlement_contract,
    );
    let work_classes = if snap.profile.work_classes.is_empty() {
        "none".to_string()
    } else {
        snap.profile
            .work_classes
            .iter()
            .map(|wc| match wc {
                WorkClass::OpenInference => "inference",
                WorkClass::RlvrRolloutVerify => "rlvr-rollout",
                WorkClass::BlindEval => "blind-eval",
                WorkClass::NullspaceDeltaStep => "nullspace-delta",
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let bound_wallet = snap.bound_wallet.as_deref().unwrap_or("unbound");
    let engine_line = cfg
        .engine_bin
        .as_ref()
        .map(|p| format!("\nengine_bin:          {}", p.display()))
        .unwrap_or_default();
    let config_line = cfg
        .config_path
        .as_ref()
        .map(|p| format!("\nconfig_file:         {}", p.display()))
        .unwrap_or_default();
    let power_line = cfg
        .power_limit_watts
        .map(|w| format!("\npower_limit_watts:   {w}"))
        .unwrap_or_default();

    format!(
        "SI @ Home Node Status\n\
         node_id:             {node_id}\n\
         profile_hint:        {}\n\
         hardware_class:      {:?}\n\
         gpu_backend:         {:?}\n\
         model_tier:          {:?}\n\
         effective_memory:    {} MiB\n\
         chain_id:            {}\n\
         settlement_contract: {}\n\
         bound_wallet:        {bound_wallet}\n\
         pairing_uri:         {pairing_uri}\n\
         work_classes:        {work_classes}\n\
         mainnet_url:         {}\n\
         local_api_bind:      {}\n\
         zap_socket:          {}\n\
         only_on_ac:          {}\n\
         pause_on_game:       {}\n\
         guard_state:         {:?} (can_mine={})\n\
         receipts:            {} (total_micro_units={}, pending_settlements={}){config_line}{engine_line}{power_line}",
        cfg.profile.as_str(),
        snap.profile.hardware_class,
        snap.profile.gpu_backend,
        snap.profile.model_tier,
        snap.profile.effective_memory_mib,
        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
        cfg.settlement_contract,
        snap.profile.transport.relay_endpoint,
        cfg.local_api_bind,
        cfg.zap_socket.display(),
        snap.profile.ac_power_required,
        cfg.pause_on_game_process,
        snap.guard.state,
        snap.guard.can_mine,
        snap.total_receipts,
        snap.total_micro_units,
        snap.pending_settlements,
    )
}

#[cfg(unix)]
async fn run_daemon(cfg: SiAtHomeCliConfig) -> Result<(), String> {
    let (svc, node_id) = init_service(&cfg)?;
    let listener = bind_zap_socket(&cfg.zap_socket)
        .await
        .map_err(|e| format!("failed to bind ZAP socket {}: {e}", cfg.zap_socket.display()))?;

    let snap = svc.status_snapshot();
    eprintln!(
        "hanzod si-at-home: ready node_id={node_id} hardware={:?} tier={:?} chain={} contract={} wallet={} zap_socket={}",
        snap.profile.hardware_class,
        snap.profile.model_tier,
        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
        cfg.settlement_contract,
        snap.bound_wallet.as_deref().unwrap_or("unbound"),
        cfg.zap_socket.display(),
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let serve_socket = cfg.zap_socket.clone();
    let server = tokio::spawn(async move {
        serve_zap_socket(listener, serve_socket, svc, shutdown_rx).await;
    });

    let mut term = signal(SignalKind::terminate())
        .map_err(|e| format!("failed to install SIGTERM handler: {e}"))?;
    let mut int = signal(SignalKind::interrupt())
        .map_err(|e| format!("failed to install SIGINT handler: {e}"))?;
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }

    let _ = shutdown_tx.send(());
    let _ = server.await;
    let _ = std::fs::remove_file(&cfg.zap_socket);
    Ok(())
}

#[cfg(not(unix))]
async fn run_daemon(cfg: SiAtHomeCliConfig) -> Result<(), String> {
    let (_svc, _node_id) = init_service(&cfg)?;
    Err("hanzod si-at-home pure binary ZAP Unix domain socket daemon requires a Unix platform".into())
}

/// Bind the pure-binary ZAP Unix domain socket with mode `0600` (no permissive race window),
/// refusing if another live daemon already answers on the socket.
#[cfg(unix)]
pub async fn bind_zap_socket(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if UnixStream::connect(path).await.is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another hanzod si-at-home is already serving {}", path.display()),
        ));
    }
    let _ = std::fs::remove_file(path);

    let listener = {
        let _guard = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: `umask` is serialized by `UMASK_LOCK` and restored immediately after `bind`.
        let old = unsafe { libc::umask(0o077) };
        let res = UnixListener::bind(path);
        unsafe { libc::umask(old) };
        res?
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serve pure binary ZAP v2 frames (`0x50..=0x5B`, 4-byte BE length prefix) on `listener`
/// until `shutdown` fires, then remove `socket_path`. Zero JSON or HTTP is accepted on this wire.
#[cfg(unix)]
pub async fn serve_zap_socket(
    listener: UnixListener,
    socket_path: PathBuf,
    svc: Arc<SiAtHomeService>,
    mut shutdown: oneshot::Receiver<()>,
) {
    // SAFETY: `geteuid` has no preconditions.
    let me = unsafe { libc::geteuid() };
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (conn, _) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        crate::proc::rate_limited_eprintln(
                            "si_at_home.zap.accept",
                            &format!("hanzod si-at-home zap accept error: {e}"),
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if conn.peer_cred().map(|c| c.uid() != me).unwrap_or(true) {
                    continue;
                }
                let svc = svc.clone();
                tokio::spawn(async move {
                    let _ = handle_zap_connection(conn, svc).await;
                });
            }
        }
    }
    drop(listener);
    let _ = std::fs::remove_file(socket_path);
}

#[cfg(unix)]
async fn handle_zap_connection(mut conn: UnixStream, svc: Arc<SiAtHomeService>) -> io::Result<()> {
    while let Some(raw_frame) = si_at_home_zap::read_stream_frame(&mut conn).await? {
        let Some(resp_frame) = si_at_home_zap::dispatch(Some(svc.as_ref()), &raw_frame) else {
            // Pure binary SI @ Home ZAP socket only serves opcodes 0x50..=0x5B (fail-closed).
            return Ok(());
        };
        si_at_home_zap::write_stream_frame(&mut conn, &resp_frame).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::si_at_home_zap::{
        decode_frame, read_stream_frame, write_stream_frame, SiStatusRequest, SiStatusResponse,
        STATUS_OK, ZAP_OP_SI_STATUS_RESP,
    };

    const VALID_EVM_WALLET: &str = "0x1111111111111111111111111111111111111111";

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_exact_nixos_unit_argv_and_overrides_config_json() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("si-at-home.json");
        let wallet_path = tmp.path().join("wallet-address");
        let data_dir = tmp.path().join("data");

        std::fs::write(
            &cfg_path,
            serde_json::json!({
                "profile": "auto",
                "mainnetUrl": "https://fallback.hanzo.ai",
                "workClasses": ["inference"],
                "modelTier": "zen7-nano",
                "localApiBind": "127.0.0.1:36901",
                "onlyWhenOnAC": false,
                "pauseOnGameProcess": false,
                "dataDir": "/var/lib/hanzo-from-json",
                "powerLimitWatts": 140
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(&wallet_path, format!("{VALID_EVM_WALLET}\n")).unwrap();

        let args = argv(&[
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--profile",
            "bc250",
            "--model-tier",
            "zen7-mini",
            "--local-api-bind",
            "127.0.0.1:36900",
            "--mainnet-url",
            "https://api.hanzo.ai",
            "--engine-bin",
            "/var/lib/hanzo/bin/hanzo-engine",
            "--work-classes",
            "inference,rlvr-rollout,blind-eval",
            "--only-on-ac",
            "--pause-on-game-process",
            "--wallet-address-file",
            wallet_path.to_str().unwrap(),
        ]);

        let parsed = parse_args(&args).expect("exact NixOS argv must parse cleanly");
        assert_eq!(parsed.mode, SiAtHomeMode::Daemon);
        assert_eq!(parsed.config_path.as_deref(), Some(cfg_path.as_path()));
        assert_eq!(parsed.data_dir, data_dir);
        assert_eq!(parsed.profile, ProfileHint::Bc250);
        assert_eq!(parsed.model_tier, ModelTierHint::Zen7Mini);
        assert_eq!(parsed.local_api_bind, "127.0.0.1:36900");
        assert_eq!(parsed.mainnet_url, "https://api.hanzo.ai");
        assert_eq!(
            parsed.engine_bin,
            Some(PathBuf::from("/var/lib/hanzo/bin/hanzo-engine"))
        );
        assert_eq!(
            parsed.work_classes,
            vec![
                WorkClass::OpenInference,
                WorkClass::RlvrRolloutVerify,
                WorkClass::BlindEval,
            ]
        );
        assert!(parsed.only_on_ac);
        assert!(parsed.pause_on_game_process);
        assert_eq!(parsed.wallet_address_file.as_deref(), Some(wallet_path.as_path()));
        assert_eq!(parsed.settlement_contract, POUI_SETTLEMENT_MAINNET_ADDRESS);
        assert_eq!(parsed.zap_socket, data_dir.join("hanzod.zap.sock"));
        assert_eq!(parsed.power_limit_watts, Some(140));

        // Also verify nullspace-delta + --status + --print-qr + --settlement-contract + --zap-socket
        let custom_sock = tmp.path().join("custom.zap.sock");
        let status_args = argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--profile",
            "rog-ally-x",
            "--model-tier",
            "zen7-35b-a3b",
            "--work-classes",
            "inference,rlvr-rollout,blind-eval,nullspace-delta",
            "--settlement-contract",
            POUI_SETTLEMENT_MAINNET_ADDRESS,
            "--zap-socket",
            custom_sock.to_str().unwrap(),
            "--status",
        ]);
        let st_cfg = parse_args(&status_args).unwrap();
        assert_eq!(st_cfg.mode, SiAtHomeMode::Status);
        assert_eq!(st_cfg.profile, ProfileHint::RogAllyX);
        assert_eq!(st_cfg.model_tier, ModelTierHint::Zen7_35bA3b);
        assert_eq!(st_cfg.work_classes, WorkClass::default_open_classes());
        assert_eq!(st_cfg.zap_socket, custom_sock);

        let qr_cfg = parse_args(&argv(&["--print-qr", "--profile=gaming-pc"])).unwrap();
        assert_eq!(qr_cfg.mode, SiAtHomeMode::PrintQr);
        assert_eq!(qr_cfg.profile, ProfileHint::GamingPc);
    }

    #[test]
    fn unknown_flag_and_invalid_values_fail_closed() {
        let err = parse_args(&argv(&["--bogus-flag"])).unwrap_err();
        assert!(err.contains("unknown flag"), "unexpected err: {err}");

        let err = parse_args(&argv(&["positional-junk"])).unwrap_err();
        assert!(err.contains("unknown flag"), "unexpected err: {err}");

        assert!(parse_args(&argv(&["--profile", "ps3"])).is_err());
        assert!(parse_args(&argv(&["--model-tier", "gpt4"])).is_err());
        assert!(parse_args(&argv(&["--work-classes", "inference,invalid"])).is_err());
        assert!(parse_args(&argv(&["--local-api-bind", "not-an-addr"])).is_err());
        assert!(parse_args(&argv(&["--mainnet-url", "ftp://bad.example"])).is_err());
        assert!(parse_args(&argv(&[
            "--settlement-contract",
            "0x0000000000000000000000000000000000000000"
        ]))
        .is_err());
        assert!(parse_args(&argv(&["--status", "--print-qr"])).is_err());
        assert!(parse_args(&argv(&["--data-dir"])).is_err());
    }

    #[test]
    fn wallet_address_file_autobinds_and_rejects_missing_or_invalid_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let wallet_path = tmp.path().join("wallet-address");
        std::fs::write(&wallet_path, format!("  {VALID_EVM_WALLET} \n")).unwrap();

        let cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--profile",
            "bc250",
            "--wallet-address-file",
            wallet_path.to_str().unwrap(),
            "--status",
        ]))
        .unwrap();

        let (svc, node_id) = init_service(&cfg).expect("valid wallet file must auto-bind");
        let snap = svc.status_snapshot();
        assert_eq!(snap.bound_wallet.as_deref(), Some(VALID_EVM_WALLET));
        assert_eq!(snap.node_id.as_deref(), Some(node_id.as_str()));
        assert_eq!(snap.chain_id, POUI_SETTLEMENT_MAINNET_CHAIN_ID);

        let status_text = format_status(&cfg, &svc, &node_id);
        assert!(status_text.contains(POUI_SETTLEMENT_MAINNET_ADDRESS));
        assert!(status_text.contains(VALID_EVM_WALLET));
        assert!(status_text.contains("hanzo://si-at-home/bind?"));

        // Missing file -> fail closed.
        let missing_cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--wallet-address-file",
            tmp.path().join("does-not-exist").to_str().unwrap(),
        ]))
        .unwrap();
        assert!(init_service(&missing_cfg).is_err());

        // Secret / private key accidentally placed in file -> fail closed AND never echoed in error.
        let secret_sentinel = "sk-live-super-secret-private-key-do-not-log";
        let bad_wallet_path = tmp.path().join("bad-wallet");
        std::fs::write(&bad_wallet_path, secret_sentinel).unwrap();
        let bad_cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--wallet-address-file",
            bad_wallet_path.to_str().unwrap(),
        ]))
        .unwrap();
        let err = match init_service(&bad_cfg) {
            Ok(_) => panic!("secret material in wallet file must be rejected"),
            Err(e) => e,
        };
        assert!(
            !err.contains(secret_sentinel),
            "error message must never echo secret material: {err}"
        );

        // 32-byte hex private key -> rejected fail-closed and never echoed.
        let priv_hex = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        std::fs::write(&bad_wallet_path, priv_hex).unwrap();
        let err = read_wallet_address_file(&bad_wallet_path).unwrap_err();
        assert!(!err.contains(priv_hex));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn end_to_end_pure_binary_zap_socket_status_exchange_and_clean_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("state");
        let sock_path = tmp.path().join("si-at-home.zap.sock");
        let wallet_path = tmp.path().join("wallet-address");
        std::fs::write(&wallet_path, format!("{VALID_EVM_WALLET}\n")).unwrap();

        let cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--profile",
            "bc250",
            "--model-tier",
            "zen7-mini",
            "--mainnet-url",
            "https://api.hanzo.ai",
            "--wallet-address-file",
            wallet_path.to_str().unwrap(),
            "--zap-socket",
            sock_path.to_str().unwrap(),
        ]))
        .unwrap();

        let (svc, node_id) = init_service(&cfg).unwrap();
        let listener = bind_zap_socket(&sock_path).await.unwrap();

        // Socket must be created with strict 0600 permissions.
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_sock = sock_path.clone();
        let server = tokio::spawn(async move {
            serve_zap_socket(listener, server_sock, svc, shutdown_rx).await;
        });

        // Connect over Unix socket and send pure binary 0x50 SiStatusRequest -> expect 0x51 SiStatusResponse.
        let mut client = UnixStream::connect(&sock_path).await.unwrap();
        let req_frame = SiStatusRequest.to_frame();
        write_stream_frame(&mut client, &req_frame).await.unwrap();

        let resp_raw = read_stream_frame(&mut client)
            .await
            .unwrap()
            .expect("must receive binary ZAP 0x51 response frame");
        let (op, payload) = decode_frame(&resp_raw).expect("valid ZAP v2 frame");
        assert_eq!(op, ZAP_OP_SI_STATUS_RESP);

        let status = SiStatusResponse::decode(payload).expect("valid SiStatusResponse payload");
        assert_eq!(status.status, STATUS_OK);
        assert_eq!(status.chain_id, POUI_SETTLEMENT_MAINNET_CHAIN_ID as u32);
        assert_eq!(
            status.hw_class,
            si_at_home_zap::hardware_class_to_wire(HardwareClass::Bc250Ps5Apu)
        );
        assert_eq!(
            status.model_tier,
            si_at_home_zap::model_tier_to_wire(ModelTier::Zen7Mini)
        );
        assert_eq!(status.node_id, node_id);
        assert_eq!(status.bound_wallet, VALID_EVM_WALLET);
        assert_eq!(status.relay_endpoint, "https://api.hanzo.ai");
        assert!(status.can_mine());
        assert!(!status.slashed());

        drop(client);
        let _ = shutdown_tx.send(());
        server.await.unwrap();

        // Clean shutdown must remove the socket file.
        assert!(
            !sock_path.exists(),
            "socket file {} should be removed on shutdown",
            sock_path.display()
        );
    }
}
