//! JSON with trailing commas. Refuse duplicate keys before an edit:
//! deserializing straight into a Value would silently lose one of them.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

pub(in crate::formats::pnpm) fn decode(text: &str) -> Result<Value, String> {
    let text = crate::formats::text::strip_bom(text);
    let json = crate::formats::package_json::strip_trailing_commas(text);
    serde_json::from_str::<Unique>(&json)
        .map(|v| v.0)
        .map_err(|e| format!("invalid v13 lockfile: {e}"))
}

struct Unique(Value);
struct Json;

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Json)
    }
}

impl<'de> Visitor<'de> for Json {
    type Value = Unique;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut input: M) -> Result<Unique, M::Error> {
        let mut fields = Map::new();
        while let Some((key, value)) = input.next_entry::<String, Unique>()? {
            if fields.insert(key, value.0).is_some() {
                return Err(de::Error::custom("duplicate key"));
            }
        }
        Ok(Unique(Value::Object(fields)))
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut input: S) -> Result<Unique, S::Error> {
        let mut items = Vec::new();
        while let Some(item) = input.next_element::<Unique>()? {
            items.push(item.0);
        }
        Ok(Unique(Value::Array(items)))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Unique, E> {
        Ok(Unique(v.into()))
    }
    fn visit_unit<E>(self) -> Result<Unique, E> {
        Ok(Unique(Value::Null))
    }
}
