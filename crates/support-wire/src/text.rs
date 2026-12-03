//! The text types message fields hold. A field that can carry text from the PC or from an
//! operator is `Filtered`, made only through the key filter's scanner (`filter::find`);
//! console output is `StreamText`, made only by the stream filter; a free-form JSON value is
//! `FilteredJson`. None has a constructor that takes text without scanning it, so a raw
//! `String` in a message does not compile, and Debug and Serialize show only filtered text.
//! Reading one from the wire scans it again. A filtered fragment retains a non-secret source
//! shape, so joins and outbound frames can continue the original scanner reading after a
//! field already withheld a key. Public JSON serialization still writes only redacted text.
//!
//! A message field cannot hold a raw `String`:
//!
//! ```compile_fail
//! let _ = support_wire::console::ConsoleInput { epoch: 0, offset: 0, data: String::from("x") };
//! ```
//!
//! ```compile_fail
//! let _ = support_wire::action::Progress { phase: Some(String::from("x")), done: 0, total: None, item: None };
//! ```
//!
//! It holds text made through the scanner:
//!
//! ```
//! use support_wire::text::Filtered;
//! let input = support_wire::console::ConsoleInput { epoch: 0, offset: 0, data: "dir\r".into() };
//! let _ = support_wire::action::Progress { phase: Some(Filtered::new("x")), done: 0, total: None, item: None };
//! assert_eq!(input.data, "dir\r");
//! ```
use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::Arc;

use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::filter::content::{self, Content, Scrubbed};
use crate::filter::{withhold_piece, Fragment, Name, RedactedEntries};

/// Text with every recovery key in it withheld.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Filtered(pub(crate) Arc<Fragment>);

impl Filtered {
    /// `text` with every key in it withheld.
    pub fn new(text: &str) -> Filtered {
        Filtered(Arc::new(Fragment::new(text)))
    }

    /// `text` filtered, cut to at most `max_bytes` with a stated mark, and filtered again.
    /// The kept part keeps its source shape.
    pub fn cut(text: &str, max_bytes: usize) -> Filtered {
        Self(Arc::new(Fragment::new(text).cut(max_bytes)))
    }

    /// `parts` joined by `separator`, filtered again as a whole.
    pub fn join<'a>(parts: impl IntoIterator<Item = &'a Filtered>, separator: &str) -> Filtered {
        Self(Arc::new(Fragment::joined(
            parts.into_iter().map(|part| part.0.as_ref()),
            separator,
        )))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<&str> for Filtered {
    fn from(text: &str) -> Filtered {
        Filtered::new(text)
    }
}

impl Deref for Filtered {
    type Target = str;

    fn deref(&self) -> &str {
        self.0.as_str()
    }
}

impl PartialEq<str> for Filtered {
    fn eq(&self, other: &str) -> bool {
        self.0.as_str() == other
    }
}

impl PartialEq<&str> for Filtered {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_str() == *other
    }
}

impl fmt::Debug for Filtered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Filtered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl Serialize for Filtered {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        content::serialize_fragment(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for Filtered {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_str(Scanned(|text| Arc::new(Fragment::new(text))))
            .map(Filtered)
    }
}

/// Reads a string through the scanner; text handed over owned is zeroed once read.
struct Scanned<T>(fn(&str) -> T);

impl<T> serde::de::Visitor<'_> for Scanned<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<T, E> {
        Ok((self.0)(text))
    }

    fn visit_string<E: serde::de::Error>(self, mut text: String) -> Result<T, E> {
        let read = (self.0)(&text);
        text.zeroize();
        Ok(read)
    }
}

/// A piece of console output as the stream filter released it. Pieces are filtered in
/// order, as one stream. A piece read on its own again (from the wire, or joined) has every
/// key between its first and last runs withheld; those two runs may continue across the
/// piece's ends, and the stream filter decided them with the whole stream in view. That read
/// changes nothing in a piece the stream filter released, so the offsets, which count these
/// bytes, stay the same on every side.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct StreamText(String);

impl StreamText {
    pub(crate) fn from_filter(text: String) -> StreamText {
        StreamText(text)
    }

    /// Consecutive pieces of one stream as one piece, scanned again as a piece.
    pub fn joined<'a>(pieces: impl IntoIterator<Item = &'a StreamText>) -> StreamText {
        let mut joined = Zeroizing::new(String::new());
        for piece in pieces {
            joined.push_str(&piece.0);
        }
        StreamText(withhold_piece(&joined))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for StreamText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for StreamText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for StreamText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for StreamText {
    fn eq(&self, other: &String) -> bool {
        &self.0 == other
    }
}

impl fmt::Debug for StreamText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for StreamText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for StreamText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        content::serialize_stream(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for StreamText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_str(Scanned(withhold_piece))
            .map(StreamText)
    }
}

/// A free-form JSON value (a reply's result) with every string in it filtered, object keys
/// included, each alone and joined in order.
#[derive(Clone)]
pub struct FilteredJson(Scrubbed, Box<Content>);

impl FilteredJson {
    pub fn new(value: serde_json::Value) -> FilteredJson {
        let mut content = Content::from_json(value);
        content.filter(&mut Default::default());
        FilteredJson(Scrubbed(content.value()), Box::new(content))
    }

    pub fn as_value(&self) -> &serde_json::Value {
        &self.0 .0
    }
}

impl Serialize for FilteredJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.1.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FilteredJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde_json::Value::deserialize(deserializer).map(FilteredJson::new)
    }
}

/// A JSON object with typed values, built by collecting borrowed labels and their values.
/// Each entry gets a distinct label even if filtering gives several labels the same text.
/// Shown labels can hold partial key residue, so the map zeroes them when freed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilteredMap<V>(BTreeMap<String, V>, BTreeMap<String, Filtered>);

impl<V> Drop for FilteredMap<V> {
    fn drop(&mut self) {
        for mut name in std::mem::take(&mut self.0).into_keys() {
            name.zeroize();
        }
        for mut name in std::mem::take(&mut self.1).into_keys() {
            name.zeroize();
        }
    }
}

impl<V> Default for FilteredMap<V> {
    fn default() -> Self {
        Self(BTreeMap::new(), BTreeMap::new())
    }
}

impl<V> FilteredMap<V> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<V> Deref for FilteredMap<V> {
    type Target = BTreeMap<String, V>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<V: Serialize> Serialize for FilteredMap<V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, value) in &self.0 {
            map.serialize_entry(&self.1[name], value)?;
        }
        map.end()
    }
}

impl Default for FilteredJson {
    fn default() -> Self {
        Self::new(serde_json::Value::Null)
    }
}
impl PartialEq for FilteredJson {
    fn eq(&self, other: &Self) -> bool {
        self.0 .0 == other.0 .0
    }
}
impl fmt::Debug for FilteredJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0 .0.fmt(f)
    }
}

fn add_filtered_label<V>(entries: &mut RedactedEntries<(Fragment, V)>, name: &str, value: V) {
    let label = Fragment::new(name);
    let changed = label.as_str() != name;
    entries.add(Name::new(label.as_str()), changed, (label, value));
}

fn finish_map<V>(entries: RedactedEntries<(Fragment, V)>) -> FilteredMap<V> {
    let mut labels = BTreeMap::new();
    let mut values = BTreeMap::new();
    for (name, (mut label, value)) in entries.finish() {
        label.label(name.as_str());
        let name = name.into_string();
        labels.insert(name.clone(), Filtered(Arc::new(label)));
        values.insert(name, value);
    }
    FilteredMap(values, labels)
}

impl<'a, V> FromIterator<(&'a str, V)> for FilteredMap<V> {
    fn from_iter<I: IntoIterator<Item = (&'a str, V)>>(items: I) -> Self {
        let mut entries = RedactedEntries::new();
        for (name, value) in items {
            add_filtered_label(&mut entries, name, value);
        }
        finish_map(entries)
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for FilteredMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntryVisitor<V>(PhantomData<V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for EntryVisitor<V> {
            type Value = FilteredMap<V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with text labels")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = RedactedEntries::new();
                while let Some(name) = map.next_key::<String>()? {
                    let name = Zeroizing::new(name);
                    add_filtered_label(&mut entries, &name, map.next_value()?);
                }
                Ok(finish_map(entries))
            }
        }

        deserializer.deserialize_map(EntryVisitor(PhantomData))
    }
}

/// A typed value's text leaves: each `Filtered` value and map label, visited once, in any
/// order. `Content::filter_typed` reads them in serialized order and hands each its result.
pub(crate) trait TypedText {
    fn each_text(&mut self, each: &mut EachText<'_>) -> Result<(), serde_json::Error>;
}

pub(crate) type EachText<'a> = dyn FnMut(&mut Filtered) -> Result<(), serde_json::Error> + 'a;

impl TypedText for Filtered {
    fn each_text(&mut self, each: &mut EachText<'_>) -> Result<(), serde_json::Error> {
        each(self)
    }
}

impl<T: TypedText> TypedText for Option<T> {
    fn each_text(&mut self, each: &mut EachText<'_>) -> Result<(), serde_json::Error> {
        self.as_mut().map_or(Ok(()), |value| value.each_text(each))
    }
}

impl<T: TypedText> TypedText for Vec<T> {
    fn each_text(&mut self, each: &mut EachText<'_>) -> Result<(), serde_json::Error> {
        self.iter_mut().try_for_each(|value| value.each_text(each))
    }
}

impl<V: TypedText> TypedText for FilteredMap<V> {
    /// A label's new text is its entry's name; the reading already made names distinct.
    fn each_text(&mut self, each: &mut EachText<'_>) -> Result<(), serde_json::Error> {
        let mut rest = Self(std::mem::take(&mut self.0), std::mem::take(&mut self.1));
        while let Some((mut name, mut label)) = rest.1.pop_first() {
            let (mut key, mut value) = rest.0.remove_entry(&name).expect("every label has a value");
            key.zeroize();
            name.zeroize();
            each(&mut label)?;
            value.each_text(each)?;
            let mut name = label.as_str().to_owned();
            if self.0.contains_key(&name) {
                name.zeroize();
                return Err(serde::ser::Error::custom("two map labels read the same"));
            }
            self.1.insert(name.clone(), label);
            self.0.insert(name, value);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::WITHHELD;
    use crate::key::tests::KEY;

    /// The type definitions of every module whose types travel or report errors: each
    /// `struct` or `enum` item, from its first line to its closing brace or semicolon.
    fn type_items(source: &str) -> Vec<String> {
        let code = source.split("#[cfg(test)]").next().unwrap_or(source);
        let mut items = Vec::new();
        let mut lines = code.lines();
        while let Some(line) = lines.next() {
            let head = line.trim_start();
            let head = head
                .strip_prefix("pub(crate) ")
                .or_else(|| head.strip_prefix("pub "))
                .unwrap_or(head);
            if !(head.starts_with("struct ") || head.starts_with("enum ")) {
                continue;
            }
            let mut item = String::from(line);
            let mut depth = line.matches('{').count() as i64 - line.matches('}').count() as i64;
            let mut opened = line.contains('{');
            while !(opened && depth == 0) && !(!opened && item.trim_end().ends_with(';')) {
                let Some(next) = lines.next() else { break };
                item.push('\n');
                item.push_str(next);
                depth += next.matches('{').count() as i64 - next.matches('}').count() as i64;
                opened |= next.contains('{');
            }
            items.push(item);
        }
        items
    }

    /// The guard: no message type, and no error type a peer's frame can fill, has a field
    /// that holds text outside the filtered text types.
    #[test]
    fn no_message_field_holds_raw_text() {
        let sources = [
            ("action.rs", include_str!("action.rs")),
            ("console.rs", include_str!("console.rs")),
            ("envelope.rs", include_str!("envelope.rs")),
            ("exec.rs", include_str!("exec.rs")),
            ("ids.rs", include_str!("ids.rs")),
            ("key.rs", include_str!("key.rs")),
            ("messages.rs", include_str!("messages.rs")),
            ("request.rs", include_str!("request.rs")),
            ("seal.rs", include_str!("seal.rs")),
            ("session.rs", include_str!("session.rs")),
            ("view.rs", include_str!("view.rs")),
        ];
        // Not message fields: the encoded frame, already zeroed, and the frame's writer.
        let allowed = ["pub struct Frame(", "struct ZeroingWriter("];
        let mut items = 0;
        for (file, source) in sources {
            for item in type_items(source) {
                items += 1;
                if allowed
                    .iter()
                    .any(|name| item.trim_start().starts_with(name))
                {
                    continue;
                }
                let words: Vec<&str> = item
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .collect();
                for raw in ["String", "Value", "Cow", "OsString", "char"] {
                    assert!(
                        !words.contains(&raw),
                        "{file}: a type holds {raw}, not a filtered text type:\n{item}"
                    );
                }
                assert!(
                    !words.contains(&"BTreeMap") && !words.contains(&"HashMap"),
                    "{file}: map labels must use FilteredMap:\n{item}"
                );
            }
        }
        assert!(
            items > 80,
            "only {items} type items read: the reader is broken"
        );
    }

    #[test]
    fn filtered_text_is_scanned_when_made_joined_and_read() {
        let (left, right) = KEY.split_at(27);
        let a = Filtered::new(left);
        let b = Filtered::new(right.trim_start_matches('-'));
        assert_eq!(a, left);
        assert_eq!(Filtered::join([&a, &b], "-"), WITHHELD);
        assert_eq!(
            Filtered::new(&format!("x {KEY} y")),
            format!("x {WITHHELD} y").as_str()
        );
        let read: Filtered = serde_json::from_str(&format!("\"{KEY}\"")).unwrap();
        assert_eq!(read, WITHHELD);
        assert_eq!(format!("{read:?}"), format!("{WITHHELD:?}"));
        let value = FilteredJson::new(serde_json::json!({ "a": [KEY] }));
        assert_eq!(value.as_value()["a"][0], WITHHELD);
    }

    #[test]
    fn filtered_map_reserves_original_labels_and_round_trips_all_entries() {
        let reserved = format!("{WITHHELD} (2)");
        let other = KEY.replace('-', " ");
        let entries = [(KEY, 1), (WITHHELD, 2), (&reserved, 3), (&other, 4)];
        for items in [entries, [entries[3], entries[2], entries[1], entries[0]]] {
            let map: FilteredMap<u32> = items.into_iter().collect();
            assert_eq!(map.len(), entries.len());
            assert_eq!(map[WITHHELD], 2);
            assert_eq!(map[&reserved], 3);
            assert!(!map.keys().any(|name| crate::filter::contains_key(name)));
            let encoded = serde_json::to_string(&map).unwrap();
            assert_eq!(
                serde_json::from_str::<FilteredMap<u32>>(&encoded).unwrap(),
                map
            );
        }
    }
}
