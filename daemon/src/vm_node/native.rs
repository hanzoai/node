// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Offline transport portion of an independently supervised Linux K3s guest.
//! This module can also be built alone. It never opens an identity file,
//! resolves a name, provisions an issuer or invokes a launcher.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;

const RUNTIME: &str = "zap+unix:///run/hanzo-vm/zap.sock";
const BOOT_SOCKET: &str = "K3S_BOOTSTRAP_ZAP_SOCKET";
const BOOT_TLS: &str = "K3S_BOOTSTRAP_ZAP_TLS_DIR";

/// Supplied independently by the trusted provisioner, never by the guest.
/// Only for an enrolled pair and a verified Cloud Hypervisor forwarding
/// reservation. None of these fields contain key or certificate bytes.
pub struct Enrollment<'a> {
    pub authorities: &'a [&'a str],
    /// If absent K3s verifies the SAN of each individual authority.
    pub server_name: Option<&'a str>,
    pub datastore_tls_dir: &'a str,
    pub guest_bootstrap_tls_dir: &'a str,
    pub host_bootstrap_tls_dir: &'a str,
    pub vsock_path: &'a str,
    pub host_bootstrap_socket: &'a str,
    pub reserved_port: u32,
    pub vmm_uid: u32,
    pub hanzod_uid: u32,
}

pub struct Transport {
    /// Transport keys for the config.yaml read by 'k3s server --config'.
    pub config_yaml: String,
    pub guest_env: [(&'static str, String); 2],
    pub host_env: [(&'static str, String); 2],
}

fn absolute(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|tail| {
        tail.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    })
}

fn hostname(name: &str) -> bool {
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return !(ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_broadcast());
    }
    name.len() <= 253
        && name.bytes().any(|b| b.is_ascii_lowercase())
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl Enrollment<'_> {
    fn validate(&self) -> Result<(), &'static str> {
        if self.hanzod_uid != self.vmm_uid
            || matches!(self.reserved_port, 0 | 1024 | 1025 | 3691 | u32::MAX)
            || !absolute(self.vsock_path)
            || self.vsock_path.matches('/').count() < 2
            || self.host_bootstrap_socket.len() >= 108
            || self.host_socket() != self.host_bootstrap_socket
        {
            return Err("invalid VMM bootstrap mapping");
        }
        let dirs = [
            self.datastore_tls_dir,
            self.guest_bootstrap_tls_dir,
            self.host_bootstrap_tls_dir,
        ];
        for (i, dir) in dirs.iter().enumerate() {
            if !absolute(dir)
                || dirs[..i].iter().any(|other| {
                    Path::new(dir).starts_with(other) || Path::new(other).starts_with(dir)
                })
            {
                return Err("separate absolute TLS directories required");
            }
        }
        let mut seen = BTreeSet::new();
        if self.authorities.is_empty()
            || self
                .authorities
                .iter()
                .any(|addr| !addr.strip_suffix(":9182").is_some_and(hostname) || !seen.insert(addr))
            || self.server_name.is_some_and(|name| !hostname(name))
        {
            return Err("invalid approved Quasar authorities or server name");
        }
        Ok(())
    }

    fn host_socket(&self) -> String {
        format!("{}_{}", self.vsock_path, self.reserved_port)
    }
}

/// Read a transport-only K3s config fragment and its separate guest
/// bootstrap environment. Reject duplicate YAML keys, disallow extra
/// fields (including additional runtimes) and never emit parser details.
/// The input document itself must never be passed to K3s.
pub fn parse(
    yaml: &str,
    env: &[(&str, &str)],
    enrollment: Option<&Enrollment<'_>>,
) -> Result<Transport, &'static str> {
    const INVALID: &str = "invalid K3s transport document";
    if yaml.len() > 16384
        || env.len() != 2
        || !env
            .iter()
            .all(|(key, _)| matches!(*key, BOOT_SOCKET | BOOT_TLS))
    {
        return Err(INVALID);
    }
    let map: serde_yaml::Mapping = serde_yaml::from_str(yaml).map_err(|_| INVALID)?;
    if map.len() != 6 {
        return Err(INVALID);
    }
    let mut fields = Vec::with_capacity(8);
    for (name, value) in &map {
        let key = name.as_str().ok_or(INVALID)?;
        let value = match (key, value) {
            ("hanzo-vm", serde_yaml::Value::Bool(true)) => "true",
            ("hanzo-vm", _) => return Err(INVALID),
            (_, serde_yaml::Value::String(s)) => s.as_str(),
            _ => return Err(INVALID),
        };
        fields.push((key, value));
    }
    fields.extend_from_slice(env);
    render(&fields, enrollment)
}

/// Parse only the six guest transport config keys and the two bootstrap
/// environment entries. Preserve duplicates in the input until checked.
/// Credentials, shell snippets, discovery paths and other settings are not
/// accepted. Never derive the approval from this input.
pub fn render(
    requested: &[(&str, &str)],
    enrollment: Option<&Enrollment<'_>>,
) -> Result<Transport, &'static str> {
    let pin = enrollment.ok_or("native transport enrollment unavailable")?;
    pin.validate()?;
    let mut endpoint = format!("zap+pq://{}", pin.authorities.join(","));
    if let Some(name) = pin.server_name {
        endpoint.push_str("?server-name=");
        endpoint.push_str(name);
    }
    let dir = pin.datastore_tls_dir;
    let fields = [
        ("datastore-endpoint", endpoint),
        ("datastore-cafile", format!("{dir}/ca.crt")),
        ("datastore-certfile", format!("{dir}/tls.crt")),
        ("datastore-keyfile", format!("{dir}/tls.key")),
        ("hanzo-vm", "true".to_owned()),
        ("container-runtime-endpoint", RUNTIME.to_owned()),
    ];
    let guest_env = [
        (BOOT_SOCKET, format!("vsock://2:{}", pin.reserved_port)),
        (BOOT_TLS, pin.guest_bootstrap_tls_dir.to_owned()),
    ];
    if requested.len() != fields.len() + guest_env.len()
        || fields
            .iter()
            .chain(&guest_env)
            .any(|(k, v)| !requested.contains(&(*k, v.as_str())))
    {
        return Err("missing, unexpected or unauthorized native boot setting");
    }
    // Reconstruct exclusively from the validated pin. No interpolation
    // from the candidate and no YAML control characters in the grammar.
    let mut config_yaml = String::new();
    for (name, value) in fields {
        if name == "hanzo-vm" {
            config_yaml.push_str("hanzo-vm: true\n");
        } else {
            config_yaml.push_str(&format!("{name}: '{value}'\n"));
        }
    }
    Ok(Transport {
        config_yaml,
        guest_env,
        host_env: [
            ("HANZO_HA_BOOTSTRAP_ZAP_SOCKET", pin.host_socket()),
            (
                "HANZO_HA_BOOTSTRAP_ZAP_TLS_DIR",
                pin.host_bootstrap_tls_dir.to_owned(),
            ),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin() -> Enrollment<'static> {
        Enrollment {
            authorities: &["192.0.2.21:9182", "192.0.2.22:9182"],
            server_name: Some("quasar.example"),
            datastore_tls_dir: "/guest/registry",
            guest_bootstrap_tls_dir: "/guest/bootstrap",
            host_bootstrap_tls_dir: "/host/bootstrap",
            vsock_path: "/run/vm/vsock.sock",
            host_bootstrap_socket: "/run/vm/vsock.sock_3692",
            reserved_port: 3692,
            vmm_uid: 1234,
            hanzod_uid: 1234,
        }
    }

    const INPUT: [(&str, &str); 8] = [
        (
            "datastore-endpoint",
            "zap+pq://192.0.2.21:9182,192.0.2.22:9182?server-name=quasar.example",
        ),
        ("datastore-cafile", "/guest/registry/ca.crt"),
        ("datastore-certfile", "/guest/registry/tls.crt"),
        ("datastore-keyfile", "/guest/registry/tls.key"),
        ("hanzo-vm", "true"),
        (
            "container-runtime-endpoint",
            "zap+unix:///run/hanzo-vm/zap.sock",
        ),
        ("K3S_BOOTSTRAP_ZAP_SOCKET", "vsock://2:3692"),
        ("K3S_BOOTSTRAP_ZAP_TLS_DIR", "/guest/bootstrap"),
    ];

    #[test]
    fn complete_bound_profile_matches_both_boot_interfaces() {
        let mut ordered = INPUT;
        ordered.reverse();
        let out = render(&ordered, Some(&pin())).unwrap();
        assert_eq!(out.config_yaml, concat!(
            "datastore-endpoint: 'zap+pq://192.0.2.21:9182,192.0.2.22:9182?server-name=quasar.example'\n",
            "datastore-cafile: '/guest/registry/ca.crt'\n",
            "datastore-certfile: '/guest/registry/tls.crt'\n",
            "datastore-keyfile: '/guest/registry/tls.key'\n",
            "hanzo-vm: true\n",
            "container-runtime-endpoint: 'zap+unix:///run/hanzo-vm/zap.sock'\n",
        ));
        assert_eq!(out.guest_env[0], (BOOT_SOCKET, "vsock://2:3692".into()));
        assert_eq!(out.guest_env[1], (BOOT_TLS, "/guest/bootstrap".into()));
        assert_eq!(
            out.host_env,
            [
                (
                    "HANZO_HA_BOOTSTRAP_ZAP_SOCKET",
                    "/run/vm/vsock.sock_3692".into()
                ),
                ("HANZO_HA_BOOTSTRAP_ZAP_TLS_DIR", "/host/bootstrap".into()),
            ]
        );
    }

    #[test]
    fn parses_only_complete_transport_document() {
        let out = render(&INPUT, Some(&pin())).unwrap();
        let decode = |yaml: &str| parse(yaml, &INPUT[6..], Some(&pin()));
        assert_eq!(
            decode(&out.config_yaml).unwrap().config_yaml,
            out.config_yaml
        );
        for extra in [
            "hanzo-vm: true",
            "token: hidden",
            "server: https://other",
            "---\nother: true",
        ] {
            assert!(decode(&format!("{}{extra}", out.config_yaml)).is_err());
        }
        assert!(decode(&out.config_yaml.replace("true", "\"true\"")).is_err());
        assert!(decode(&out.config_yaml.replace("true", "false")).is_err());
        assert!(parse(&out.config_yaml, &[INPUT[6], INPUT[6]], Some(&pin())).is_err());
    }

    #[test]
    fn per_authority_san_requires_an_explicit_matching_plan() {
        let mut input = INPUT;
        input[0].1 = "zap+pq://quasar.example:9182";
        assert!(render(&input, Some(&pin())).is_err());
        let mut p = pin();
        p.server_name = None;
        p.authorities = &["quasar.example:9182"];
        assert!(render(&input, Some(&p)).is_ok());
    }

    #[test]
    fn no_implicit_issuer_defaults_or_overrides() {
        assert!(render(&INPUT, None).is_err());
        for i in 0..INPUT.len() {
            let mut values = INPUT.to_vec();
            values.remove(i);
            assert!(render(&values, Some(&pin())).is_err());
            values.push(values[0]);
            assert!(render(&values, Some(&pin())).is_err());
        }
        let mut extra = INPUT.to_vec();
        extra.push(("image-service-endpoint", "tcp://example"));
        assert!(render(&extra, Some(&pin())).is_err());
    }

    #[test]
    fn rejects_transport_or_identity_changes_without_echo() {
        for (i, value) in [
            (0, "http://192.0.2.21:2379"),
            (0, "zap+pq://192.0.2.21:9182,zap+pq://192.0.2.22:9182"),
            (
                0,
                "zap+pq://192.0.2.21:9182,192.0.2.22:9182?server-name=wrong.example",
            ),
            (0, "zap+pq://192.0.2.21:9182?cert-dir=/other"),
            (1, "/guest/registry/../ca.crt"),
            (2, "/guest/bootstrap/tls.crt"),
            (3, "synthetic-sensitive-input"),
            (4, "false"),
            (5, "zap+tcp://example:9191"),
            (5, "zap+unix:///run/other.sock"),
            (6, "vsock://3:3692"),
            (6, "vsock://2:03692"),
            (6, "/run/local.sock"),
            (7, "/guest/registry"),
        ] {
            let mut input = INPUT;
            input[i].1 = value;
            assert_eq!(
                render(&input, Some(&pin())).err(),
                Some("missing, unexpected or unauthorized native boot setting")
            );
        }
    }

    #[test]
    fn independently_rejects_bad_pins() {
        for p in [
            Enrollment {
                hanzod_uid: 77,
                ..pin()
            },
            Enrollment {
                reserved_port: 0,
                ..pin()
            },
            Enrollment {
                reserved_port: u32::MAX,
                ..pin()
            },
            Enrollment {
                host_bootstrap_socket: "/run/other_3692",
                ..pin()
            },
            Enrollment {
                vsock_path: "/run/../vm",
                ..pin()
            },
            Enrollment {
                host_bootstrap_tls_dir: "/guest/bootstrap",
                ..pin()
            },
            Enrollment {
                guest_bootstrap_tls_dir: "/guest/registry/boot",
                ..pin()
            },
            Enrollment {
                datastore_tls_dir: "/guest/registry'\ntoken: x",
                ..pin()
            },
            Enrollment {
                authorities: &[],
                ..pin()
            },
            Enrollment {
                authorities: &["a:9182", "a:9182"],
                ..pin()
            },
            Enrollment {
                authorities: &["a@b:9182"],
                ..pin()
            },
            Enrollment {
                authorities: &["a:2379"],
                ..pin()
            },
            Enrollment {
                server_name: Some("q&ca=/untrusted"),
                ..pin()
            },
        ] {
            assert!(p.validate().is_err());
        }
        for port in [1024, 1025, 3691] {
            let sock = format!("/run/vm/vsock.sock_{port}");
            assert!(Enrollment {
                reserved_port: port,
                host_bootstrap_socket: &sock,
                ..pin()
            }
            .validate()
            .is_err());
        }
    }
}
