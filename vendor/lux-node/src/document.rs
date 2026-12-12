// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! A JSON document as Go's `encoding/json` reads it, which is how luxd reads
//! a genesis and an upgrade document.
//!
//! Into a struct, a member names a field when its key FOLDS to the field's
//! tag — ASCII case, and the Kelvin sign and the long s, which fold to K and S
//! (`foldName`, encoding/json fold.go) — and of several such members every one
//! is decoded, in document order, so the last one wins and any one that does
//! not decode is an error (decode.go `object`). Into a map, a member is found
//! by its exact key, the last of equal keys winning. serde_json keeps neither
//! the order nor the repeats this needs, so a document is read into a [`Doc`].

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Number;

/// A JSON value with every object member kept, in document order.
#[derive(Clone, Debug, PartialEq)]
pub enum Doc {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Doc>),
    Object(Vec<(String, Doc)>),
}

impl Doc {
    pub fn parse(raw: &str) -> Result<Self, String> {
        serde_json::from_str(raw).map_err(|e| format!("not JSON: {e}"))
    }

    /// The members of an object, in document order; none for anything else.
    pub fn members(&self) -> impl Iterator<Item = (&str, &Doc)> {
        let all: &[(String, Doc)] = match self {
            Doc::Object(m) => m,
            _ => &[],
        };
        all.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Every member that names the struct field `tag`, in document order:
    /// each one Go decodes into it.
    pub fn fields(&self, tag: &str) -> Vec<&Doc> {
        self.members().filter(|(k, _)| names(k, tag)).map(|(_, v)| v).collect()
    }

    /// The member Go's map lookup `m[key]` finds: the last with exactly that
    /// key.
    pub fn member(&self, key: &str) -> Option<&Doc> {
        self.members().filter(|(k, _)| *k == key).map(|(_, v)| v).last()
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Doc::Null)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Doc::String(s) => Some(s),
            _ => None,
        }
    }
}

/// Whether the member `key` names the struct field `tag`.
pub fn names(key: &str, tag: &str) -> bool {
    fold(key) == fold(tag)
}

/// Go's `foldName`: a key as every key it matches folds to.
fn fold(key: &str) -> String {
    key.chars()
        .map(|c| match c {
            '\u{212A}' => 'K',
            '\u{017F}' => 'S',
            c => c.to_ascii_uppercase(),
        })
        .collect()
}

impl<'de> Deserialize<'de> for Doc {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Read)
    }
}

struct Read;

impl<'de> Visitor<'de> for Read {
    type Value = Doc;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_unit<E>(self) -> Result<Doc, E> {
        Ok(Doc::Null)
    }
    fn visit_bool<E>(self, b: bool) -> Result<Doc, E> {
        Ok(Doc::Bool(b))
    }
    fn visit_u64<E>(self, n: u64) -> Result<Doc, E> {
        Ok(Doc::Number(n.into()))
    }
    fn visit_i64<E>(self, n: i64) -> Result<Doc, E> {
        Ok(Doc::Number(n.into()))
    }
    fn visit_f64<E>(self, n: f64) -> Result<Doc, E> {
        Ok(Number::from_f64(n).map_or(Doc::Null, Doc::Number))
    }
    fn visit_str<E>(self, s: &str) -> Result<Doc, E> {
        Ok(Doc::String(s.to_owned()))
    }
    fn visit_string<E>(self, s: String) -> Result<Doc, E> {
        Ok(Doc::String(s))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Doc, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element()? {
            out.push(v);
        }
        Ok(Doc::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Doc, A::Error> {
        let mut out = Vec::new();
        while let Some((k, v)) = map.next_entry::<String, Doc>()? {
            out.push((k, v));
        }
        Ok(Doc::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_is_every_member_whose_key_folds_to_its_tag_and_the_last_wins() {
        let d = Doc::parse(r#"{"chainId": 1, "CHAINID": 2, "chainid": 3, "chain_id": 4}"#)
            .expect("JSON");
        let seen: Vec<&Doc> = d.fields("chainId");
        assert_eq!(seen.len(), 3);
        assert_eq!(seen.last(), Some(&&Doc::Number(3u64.into())));
        // Repeats of one key stay where they were: the last in the document
        // is the last one decoded.
        let d = Doc::parse(r#"{"a": 1, "A": 2, "a": 3}"#).expect("JSON");
        assert_eq!(d.fields("a").last(), Some(&&Doc::Number(3u64.into())));
        assert_eq!(d.member("A"), Some(&Doc::Number(2u64.into())));
        assert_eq!(d.member("a"), Some(&Doc::Number(3u64.into())));
    }

    #[test]
    fn the_kelvin_sign_and_the_long_s_fold_as_go_folds_them() {
        let d =
            Doc::parse("{\"bloc\u{212A}Timestamp\": 5, \"di\u{017F}able\": true}").expect("JSON");
        assert_eq!(d.fields("blockTimestamp").len(), 1);
        assert_eq!(d.fields("disable"), vec![&Doc::Bool(true)]);
        // Nothing else outside ASCII folds to it.
        let d = Doc::parse("{\"\u{0131}d\": 1}").expect("JSON");
        assert!(d.fields("id").is_empty());
    }
}
