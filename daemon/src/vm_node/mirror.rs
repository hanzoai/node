// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The labels and taints a host node carries that pods select on, copied once to the VM
//! node. `node.vm.mirror` names the keys; the values come from the host node. The result is
//! stored in `mirror.json` and never read from the host again, because the host node goes.

use super::config::{refused_key, Mirror, Taint};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Copied {
    pub labels: BTreeMap<String, String>,
    pub taints: Vec<Taint>,
}

/// What `want` names, taken from the node object `node` (`kubectl get node -o json`).
/// A key the host node does not carry is an error: a pod selects on it, so a node
/// without it must not join looking complete.
pub fn select(node: &Value, want: &Mirror) -> Result<Copied, String> {
    let name = node
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if name != want.node {
        return Err(format!(
            "mirror: asked for node {:?}, got {name:?}",
            want.node
        ));
    }
    let labels = node.pointer("/metadata/labels").and_then(Value::as_object);
    let taints = node.pointer("/spec/taints").and_then(Value::as_array);
    let mut out = Copied::default();
    for key in &want.labels {
        if let Some(why) = refused_key(key) {
            return Err(format!("mirror: label {key:?} is refused: {why}"));
        }
        let value = labels
            .and_then(|l| l.get(key))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("mirror: node {name} has no label {key}"))?;
        out.labels.insert(key.clone(), value.to_string());
    }
    for key in &want.taints {
        if let Some(why) = refused_key(key) {
            return Err(format!("mirror: taint {key:?} is refused: {why}"));
        }
        let before = out.taints.len();
        for t in taints
            .into_iter()
            .flatten()
            .filter(|t| t.get("key").and_then(Value::as_str) == Some(key.as_str()))
        {
            let text = format!(
                "{key}{}:{}",
                t.get("value")
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                    .map(|v| format!("={v}"))
                    .unwrap_or_default(),
                t.get("effect").and_then(Value::as_str).unwrap_or_default()
            );
            out.taints.push(
                text.parse()
                    .map_err(|e| format!("mirror: node {name}: {e}"))?,
            );
        }
        if out.taints.len() == before {
            return Err(format!("mirror: node {name} has no taint {key}"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn host() -> Value {
        json!({
            "metadata": {"name": "box", "labels": {
                "hanzo.ai/storage-tier": "archive",
                "kubernetes.io/hostname": "box",
                "node-role.kubernetes.io/control-plane": "true",
                "hanzo.ai/kata": "true",
                "tier": "a"
            }},
            "spec": {"taints": [
                {"key": "hanzo.ai/dedicated", "value": "infra", "effect": "NoSchedule"},
                {"key": "hanzo.ai/dedicated", "effect": "NoExecute"},
                {"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule"}
            ]}
        })
    }

    fn want(labels: &[&str], taints: &[&str]) -> Mirror {
        Mirror {
            node: "box".into(),
            labels: labels.iter().map(|s| s.to_string()).collect(),
            taints: taints.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn only_the_named_keys_are_copied() {
        let got = select(
            &host(),
            &want(&["hanzo.ai/storage-tier", "tier"], &["hanzo.ai/dedicated"]),
        )
        .unwrap();
        assert_eq!(got.labels.len(), 2);
        assert_eq!(got.labels["hanzo.ai/storage-tier"], "archive");
        assert_eq!(got.labels["tier"], "a");
        let taints: Vec<String> = got.taints.iter().map(Taint::to_string).collect();
        assert_eq!(
            taints,
            [
                "hanzo.ai/dedicated=infra:NoSchedule",
                "hanzo.ai/dedicated:NoExecute"
            ]
        );
        // Nothing is named, nothing is copied: not the kata qualification, not the cordon, not the roles.
        assert_eq!(select(&host(), &want(&[], &[])).unwrap(), Copied::default());
    }

    #[test]
    fn a_missing_key_or_the_wrong_node_is_an_error() {
        let e = select(&host(), &want(&["hanzo.ai/absent"], &[])).unwrap_err();
        assert!(e.contains("no label hanzo.ai/absent"), "{e}");
        let e = select(&host(), &want(&[], &["hanzo.ai/absent"])).unwrap_err();
        assert!(e.contains("no taint hanzo.ai/absent"), "{e}");
        let mut other = want(&[], &[]);
        other.node = "else".into();
        assert!(select(&host(), &other)
            .unwrap_err()
            .contains("asked for node"));
    }

    #[test]
    fn what_qualifies_a_node_is_refused_even_if_the_host_carries_it() {
        for key in [
            "hanzo.ai/kata",
            "kubernetes.io/hostname",
            "node-role.kubernetes.io/control-plane",
        ] {
            let e = select(&host(), &want(&[key], &[])).unwrap_err();
            assert!(e.contains("is refused"), "{e}");
        }
        let e = select(&host(), &want(&[], &["node.kubernetes.io/unschedulable"])).unwrap_err();
        assert!(e.contains("is refused"), "{e}");
    }

    #[test]
    fn the_copy_survives_a_round_trip() {
        let got = select(&host(), &want(&["tier"], &["hanzo.ai/dedicated"])).unwrap();
        let text = serde_json::to_string(&got).unwrap();
        assert_eq!(serde_json::from_str::<Copied>(&text).unwrap(), got);
        assert!(serde_json::from_str::<Copied>(r#"{"labels":{},"taints":[],"x":1}"#).is_err());
        assert!(serde_json::from_str::<Copied>(r#"{"labels":{},"taints":["no-effect"]}"#).is_err());
    }
}
