//! Typed text leaves survive serialization until the session's filter reads them.
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use serde::ser::{
    Error as _, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
};
use serde::{Serialize, Serializer};
use serde_json::Value;
use zeroize::Zeroize;

use super::{
    find, find_piece, is_name, Befores, Carry, Fragment, Name, Part, RedactedEntries, Withheld,
};
use crate::text::TypedText;

const LEAF: &str = "support-wire::filtered-fragment";

#[derive(Clone, Default)]
pub(crate) struct Text {
    fragment: Arc<Fragment>,
    console: bool,
    joined: bool,
    /// Place in the captured reading, so every filter pass reads the captured text.
    at: usize,
}

impl Text {
    fn part(&self) -> Part<'_> {
        let source = &self.fragment.source;
        Part {
            text: source,
            alone: if self.console {
                find_piece(self.fragment.as_str())
            } else {
                find(source, false, Befores::default())
            },
            joined: self.joined && !source.is_empty(),
        }
    }
}

/// A typed leaf a capture takes by reference: its fragment is never copied through serde.
struct Leaf {
    fragment: Arc<Fragment>,
    console: bool,
    joined: bool,
}

thread_local! {
    /// `Some` while a capture takes one leaf; the leaf is handed over in place of `None`.
    static TAKING: RefCell<Option<Option<Leaf>>> = const { RefCell::new(None) };
}

/// Arms the hand-over for one leaf and restores the previous state when dropped, so a failed
/// or nested capture cannot leave a leaf for another to take.
struct Taking(Option<Option<Leaf>>);

impl Taking {
    fn arm() -> Self {
        Self(TAKING.with(|slot| slot.replace(Some(None))))
    }

    fn take(self) -> Option<Leaf> {
        TAKING.with(|slot| slot.borrow_mut().as_mut().and_then(Option::take))
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        let previous = self.0.take();
        TAKING.with(|slot| *slot.borrow_mut() = previous);
    }
}

pub(crate) fn serialize_fragment<S: Serializer>(
    fragment: &Arc<Fragment>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_newtype_struct(
        LEAF,
        &Projection {
            fragment,
            console: false,
            joined: true,
        },
    )
}

pub(crate) fn serialize_stream<S: Serializer>(
    text: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let fragment = Arc::new(Fragment::literal(text));
    serializer.serialize_newtype_struct(
        LEAF,
        &Projection {
            fragment: &fragment,
            console: true,
            joined: true,
        },
    )
}

struct Projection<'a> {
    fragment: &'a Arc<Fragment>,
    console: bool,
    joined: bool,
}

impl Serialize for Projection<'_> {
    /// Display text for every serializer; a capture taking this leaf gets the typed fragment.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let taken = TAKING.with(|slot| match &mut *slot.borrow_mut() {
            Some(leaf @ None) => {
                *leaf = Some(Leaf {
                    fragment: Arc::clone(self.fragment),
                    console: self.console,
                    joined: self.joined,
                });
                true
            }
            _ => false,
        });
        if taken {
            serializer.serialize_unit()
        } else {
            serializer.serialize_str(self.fragment.as_str())
        }
    }
}

#[derive(Clone)]
pub(crate) enum Content {
    Scalar(Scrubbed),
    Text(Text),
    Array(Vec<Content>),
    Object(BTreeMap<Name, Field>),
}

#[derive(Clone)]
pub(crate) struct Scrubbed(pub(crate) Value);
impl Drop for Scrubbed {
    fn drop(&mut self) {
        zero_value(std::mem::take(&mut self.0));
    }
}
fn zero_value(value: Value) {
    match value {
        Value::String(mut text) => text.zeroize(),
        Value::Array(items) => items.into_iter().for_each(zero_value),
        Value::Object(items) => {
            for (mut name, value) in items {
                name.zeroize();
                zero_value(value);
            }
        }
        _ => {}
    }
}
impl Scrubbed {
    fn take(mut self) -> Value {
        std::mem::take(&mut self.0)
    }
}

#[derive(Clone)]
pub(crate) struct Field {
    label: Option<Text>,
    value: Content,
}

impl Content {
    pub(crate) fn capture(value: &impl Serialize) -> Result<Self, serde_json::Error> {
        value.serialize(Capture)
    }

    /// Reads `value`'s typed text after `carry` as `filter` does, and gives each typed leaf
    /// its filtered fragment back by identity, so no display text is read again as source.
    /// The carry moves on only when every leaf took its reading.
    pub(crate) fn filter_typed<T: Serialize + TypedText>(
        value: &mut T,
        carry: &mut Carry,
    ) -> Result<(), Error> {
        let mut seen = HashSet::new();
        value.each_text(&mut |leaf| {
            // One leaf shared by two fields reads differently in each place.
            if !seen.insert(Arc::as_ptr(&leaf.0)) {
                leaf.0 = Arc::new(Fragment::clone(&leaf.0));
            }
            Ok(())
        })?;
        let mut content = Self::capture(value)?;
        let mut origins = Vec::new();
        content.visit(&mut |text| origins.push(Arc::as_ptr(&text.fragment)));
        let mut next = carry.clone();
        content.filter(&mut next);
        let mut read = HashMap::with_capacity(origins.len());
        content.visit(&mut |text| {
            read.insert(origins[text.at], Arc::clone(&text.fragment));
        });
        value.each_text(&mut |leaf| match read.remove(&Arc::as_ptr(&leaf.0)) {
            Some(fragment) => {
                leaf.0 = fragment;
                Ok(())
            }
            None => Err(Error::custom("a typed leaf was not captured")),
        })?;
        if !read.is_empty() {
            return Err(Error::custom("a captured leaf has no typed place"));
        }
        *carry = next;
        Ok(())
    }

    pub(crate) fn from_json(value: Value) -> Self {
        match value {
            Value::String(mut text) => {
                let fragment = Arc::new(Fragment::new(&text));
                let joined = !is_name(&text);
                text.zeroize();
                Self::Text(Text {
                    fragment,
                    console: false,
                    joined,
                    at: 0,
                })
            }
            Value::Array(items) => Self::Array(items.into_iter().map(Self::from_json).collect()),
            Value::Object(items) => {
                let mut entries = RedactedEntries::new();
                for (mut name, value) in items {
                    let fragment = Arc::new(Fragment::new(&name));
                    let changed = fragment.as_str() != name;
                    entries.add(
                        Name::new(fragment.as_str()),
                        changed,
                        Field {
                            label: Some(Text {
                                fragment,
                                console: false,
                                joined: !is_name(&name),
                                at: 0,
                            }),
                            value: Self::from_json(value),
                        },
                    );
                    name.zeroize();
                }
                Self::Object(finish_labels(entries))
            }
            scalar => Self::Scalar(Scrubbed(scalar)),
        }
    }

    pub(crate) fn value(&self) -> Value {
        match self {
            Self::Scalar(value) => value.0.clone(),
            Self::Text(text) => Value::String(text.fragment.as_str().to_owned()),
            Self::Array(items) => Value::Array(items.iter().map(Self::value).collect()),
            Self::Object(items) => Value::Object(
                items
                    .iter()
                    .map(|(name, field)| (name.as_str().to_owned(), field.value.value()))
                    .collect(),
            ),
        }
    }

    /// Withholds keys in every text read after `carry`, in the order the result serializes,
    /// and carries the end of that reading on. A withheld label can move within its map, so
    /// the captured texts are read again in the new order until it holds. Withheld ranges only
    /// accumulate, so each further pass newly withholds label bytes and the order settles.
    pub(crate) fn filter(&mut self, carry: &mut Carry) {
        let mut count = 0;
        self.visit_mut(&mut |text| {
            text.at = count;
            count += 1;
        });
        let mut captured = Vec::with_capacity(count);
        self.visit(&mut |text| captured.push(text.clone()));
        let mut withheld = vec![Withheld::default(); count];
        let mut order: Vec<usize> = (0..count).collect();
        loop {
            let mut next = carry.clone();
            let parts: Vec<_> = order.iter().map(|&at| captured[at].part()).collect();
            for (&at, found) in order.iter().zip(next.read(&parts)) {
                withheld[at].add(found);
            }
            drop(parts);
            let mut shown = self.clone();
            shown.edit(&mut |text| {
                let mut out = captured[text.at].clone();
                let changed =
                    Arc::make_mut(&mut out.fragment).redact(withheld[text.at].clone(), out.console);
                (out, changed)
            });
            let read = std::mem::take(&mut order);
            shown.visit(&mut |text| order.push(text.at));
            if order == read {
                *self = shown;
                *carry = next;
                return;
            }
        }
    }

    fn visit_mut(&mut self, write: &mut impl FnMut(&mut Text)) {
        match self {
            Self::Text(text) => write(text),
            Self::Array(items) => items.iter_mut().for_each(|item| item.visit_mut(write)),
            Self::Object(items) => {
                for field in items.values_mut() {
                    if let Some(label) = &mut field.label {
                        write(label);
                    }
                    field.value.visit_mut(write);
                }
            }
            Self::Scalar(_) => {}
        }
    }

    fn visit(&self, read: &mut impl FnMut(&Text)) {
        match self {
            Self::Text(text) => read(text),
            Self::Array(items) => items.iter().for_each(|item| item.visit(read)),
            Self::Object(items) => {
                for field in items.values() {
                    if let Some(label) = &field.label {
                        read(label);
                    }
                    field.value.visit(read);
                }
            }
            Self::Scalar(_) => {}
        }
    }

    fn edit(&mut self, replace: &mut impl FnMut(&Text) -> (Text, bool)) {
        match self {
            Self::Text(text) => *text = replace(text).0,
            Self::Array(items) => items.iter_mut().for_each(|item| item.edit(replace)),
            Self::Object(items) => {
                let mut entries = RedactedEntries::new();
                for (name, mut field) in std::mem::take(items) {
                    let (name, changed) = match &mut field.label {
                        Some(label) => {
                            let (text, changed) = replace(label);
                            *label = text;
                            (Name::new(label.fragment.as_str()), changed)
                        }
                        None => (name, false),
                    };
                    field.value.edit(replace);
                    entries.add(name, changed, field);
                }
                *items = finish_labels(entries);
            }
            Self::Scalar(_) => {}
        }
    }
}

fn finish_labels(entries: RedactedEntries<Field>) -> BTreeMap<Name, Field> {
    let mut entries = entries.finish();
    for (name, field) in &mut entries {
        if let Some(label) = &mut field.label {
            if label.fragment.as_str() != name.as_str() {
                Arc::make_mut(&mut label.fragment).label(name.as_str());
            }
        }
    }
    entries
}

impl Serialize for Content {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Scalar(value) => value.0.serialize(serializer),
            Self::Text(text) => serializer.serialize_newtype_struct(
                LEAF,
                &Projection {
                    fragment: &text.fragment,
                    console: text.console,
                    joined: text.joined,
                },
            ),
            Self::Array(items) => items.serialize(serializer),
            Self::Object(items) => {
                let mut map = serializer.serialize_map(Some(items.len()))?;
                for (name, field) in items {
                    match &field.label {
                        Some(label) => map.serialize_entry(&ProjectionKey(label), &field.value)?,
                        None => map.serialize_entry(name.as_str(), &field.value)?,
                    }
                }
                map.end()
            }
        }
    }
}

struct ProjectionKey<'a>(&'a Text);
impl Serialize for ProjectionKey<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct(
            LEAF,
            &Projection {
                fragment: &self.0.fragment,
                console: false,
                joined: self.0.joined,
            },
        )
    }
}

#[derive(Clone, Copy)]
struct Capture;
type Error = serde_json::Error;
type Result<T, E = Error> = std::result::Result<T, E>;

macro_rules! scalar {
    ($($name:ident($value:ident:$ty:ty)),* $(,)?) => { $(
        fn $name(self, $value:$ty) -> Result<Content> { Ok(Content::Scalar(Scrubbed(serde_json::to_value($value)?))) }
    )* };
}

impl Serializer for Capture {
    type Ok = Content;
    type Error = Error;
    type SerializeSeq = Sequence;
    type SerializeTuple = Sequence;
    type SerializeTupleStruct = Sequence;
    type SerializeTupleVariant = Sequence;
    type SerializeMap = Object;
    type SerializeStruct = Object;
    type SerializeStructVariant = Object;
    scalar! { serialize_bool(value:bool), serialize_i8(value:i8), serialize_i16(value:i16), serialize_i32(value:i32), serialize_i64(value:i64), serialize_u8(value:u8), serialize_u16(value:u16), serialize_u32(value:u32), serialize_u64(value:u64), serialize_f32(value:f32), serialize_f64(value:f64), serialize_char(value:char), serialize_str(value:&str), serialize_bytes(value:&[u8]) }
    fn serialize_none(self) -> Result<Content> {
        self.serialize_unit()
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Content> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<Content> {
        Ok(Content::Scalar(Scrubbed(Value::Null)))
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Content> {
        self.serialize_unit()
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<Content> {
        self.serialize_str(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<Content> {
        if name == LEAF {
            let taking = Taking::arm();
            value.serialize(self)?;
            let leaf = taking
                .take()
                .ok_or_else(|| Error::custom("a filtered leaf was not handed over"))?;
            Ok(Content::Text(Text {
                fragment: leaf.fragment,
                console: leaf.console,
                joined: leaf.joined,
                at: 0,
            }))
        } else {
            value.serialize(self)
        }
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Content> {
        Ok(named(variant, value.serialize(self)?))
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Sequence> {
        Ok(Sequence {
            items: Vec::with_capacity(len.unwrap_or(0)),
            variant: None,
        })
    }
    fn serialize_tuple(self, len: usize) -> Result<Sequence> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(self, _: &'static str, len: usize) -> Result<Sequence> {
        self.serialize_tuple(len)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Sequence> {
        Ok(Sequence {
            items: Vec::with_capacity(len),
            variant: Some(variant),
        })
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Object> {
        Ok(Object::default())
    }
    fn serialize_struct(self, _: &'static str, len: usize) -> Result<Object> {
        self.serialize_map(Some(len))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Object> {
        Ok(Object {
            variant: Some(variant),
            ..Object::default()
        })
    }
    fn collect_str<T: ?Sized + fmt::Display>(self, value: &T) -> Result<Content> {
        self.serialize_str(&value.to_string())
    }
}

fn named(name: &str, value: Content) -> Content {
    Content::Object([(Name::new(name), Field { label: None, value })].into())
}

struct Sequence {
    items: Vec<Content>,
    variant: Option<&'static str>,
}
impl Sequence {
    fn push<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        self.items.push(value.serialize(Capture)?);
        Ok(())
    }
    fn finish(self) -> Content {
        let value = Content::Array(self.items);
        match self.variant {
            Some(variant) => named(variant, value),
            None => value,
        }
    }
}
macro_rules! sequence {
    ($trait:ident,$method:ident) => {
        impl $trait for Sequence {
            type Ok = Content;
            type Error = Error;
            fn $method<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
                self.push(value)
            }
            fn end(self) -> Result<Content> {
                Ok(self.finish())
            }
        }
    };
}
sequence!(SerializeSeq, serialize_element);
sequence!(SerializeTuple, serialize_element);
sequence!(SerializeTupleStruct, serialize_field);
sequence!(SerializeTupleVariant, serialize_field);

#[derive(Default)]
struct Object {
    fields: BTreeMap<Name, Field>,
    key: Option<Content>,
    variant: Option<&'static str>,
}
impl Object {
    fn field<T: ?Sized + Serialize>(&mut self, key: &str, value: &T) -> Result<()> {
        self.fields.insert(
            Name::new(key),
            Field {
                label: None,
                value: value.serialize(Capture)?,
            },
        );
        Ok(())
    }
    fn finish(self) -> Result<Content> {
        if self.key.is_some() {
            return Err(Error::custom("map value missing"));
        }
        let value = Content::Object(self.fields);
        Ok(match self.variant {
            Some(variant) => named(variant, value),
            None => value,
        })
    }
}
impl SerializeMap for Object {
    type Ok = Content;
    type Error = Error;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<()> {
        self.key = Some(key.serialize(Capture)?);
        Ok(())
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<()> {
        let key = self
            .key
            .take()
            .ok_or_else(|| Error::custom("map key missing"))?;
        let (name, label) = match key {
            Content::Text(text) => (Name::new(text.fragment.as_str()), Some(text)),
            Content::Scalar(value) => match value.take() {
                Value::String(mut text) => {
                    let name = Name::new(&text);
                    text.zeroize();
                    (name, None)
                }
                Value::Number(number) => (Name::new(&number.to_string()), None),
                _ => return Err(Error::custom("map key must be text or an integer")),
            },
            _ => return Err(Error::custom("map key must be text or an integer")),
        };
        self.fields.insert(
            name,
            Field {
                label,
                value: value.serialize(Capture)?,
            },
        );
        Ok(())
    }
    fn end(self) -> Result<Content> {
        self.finish()
    }
}
macro_rules! object {
    ($trait:ident) => {
        impl $trait for Object {
            type Ok = Content;
            type Error = Error;
            fn serialize_field<T: ?Sized + Serialize>(
                &mut self,
                key: &'static str,
                value: &T,
            ) -> Result<()> {
                self.field(key, value)
            }
            fn end(self) -> Result<Content> {
                self.finish()
            }
        }
    };
}
object!(SerializeStruct);
object!(SerializeStructVariant);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::{Filtered, FilteredJson, FilteredMap};
    const KEY: &str = "123453-234564-345675-456786-567897-678997-111111-222222";

    #[test]
    fn json_and_typed_map_labels_keep_the_source_reading() {
        let json = FilteredJson::new(serde_json::json!([KEY, "-333333 done"]));
        assert!(!json.as_value()[1]
            .as_str()
            .unwrap()
            .chars()
            .any(|c| c.is_ascii_digit()));
        let map: FilteredMap<Filtered> =
            [(KEY, Filtered::new("-333333 done"))].into_iter().collect();
        let mut content = Content::capture(&map).unwrap();
        content.filter(&mut Carry::default());
        let value = content.value();
        assert!(!value
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .as_str()
            .unwrap()
            .chars()
            .any(|c| c.is_ascii_digit()));
        assert_eq!(
            serde_json::to_value(&map)
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn the_carry_is_the_flat_reading_of_the_captured_texts_in_serialized_order() {
        // Generated messages: a key start, then a map whose label and value finish it beside
        // labels sorting on either side of a withheld one, then a continuation. The reference
        // reads the captured strings flat, in the order the filtered map serializes.
        let mut reordered = 0;
        for seed in 0..144usize {
            let p = seed % 6;
            let cut = p + 1 + (seed * 7) % (KEY.len() - p - 1);
            let other = ["Z", "0", "a b"][seed / 6 % 3];
            let last = ["", "plain words"][seed / 18 % 2];
            // The continuation may start inside the map and finish in the next message.
            let (rest, next) = [("", "-333333 done"), ("-3", "33333-444444 done")][seed / 36 % 2];
            let map = serde_json::json!({
                "m": { &KEY[p..cut]: format!("{}{rest}", &KEY[cut..]), other: "prose" },
                "n": last,
            });
            let mut captured = Vec::new();
            Content::from_json(map.clone())
                .visit(&mut |text| captured.push(text.fragment.as_str().to_owned()));

            let mut carry = Carry::default();
            let mut start = Content::from_json(serde_json::json!(&KEY[..p]));
            start.filter(&mut carry);
            let mut content = Content::from_json(map);
            content.filter(&mut carry);
            let mut order = Vec::new();
            content.visit(&mut |text| order.push(text.at));
            reordered += usize::from(order.windows(2).any(|w| w[0] > w[1]));
            let mut shown = Vec::new();
            content.visit(&mut |text| shown.push(text.fragment.as_str().to_owned()));
            let mut tail = Content::from_json(serde_json::json!(next));
            tail.filter(&mut carry);

            let mut flat = super::super::MessageFilter::new();
            flat.filter_strings(&mut [&mut KEY[..p].to_owned()]);
            let mut texts: Vec<String> = order.iter().map(|&at| captured[at].clone()).collect();
            flat.filter_strings(&mut texts.iter_mut().collect::<Vec<_>>());
            let mut expected = next.to_owned();
            flat.filter_strings(&mut [&mut expected]);

            assert_eq!(tail.value(), Value::String(expected), "seed {seed}");
            for (got, flat) in shown.iter().zip(&texts) {
                let digits = |text: &str| text.bytes().any(|b| b.is_ascii_digit());
                assert!(
                    digits(flat) || !digits(got),
                    "seed {seed}: {got:?} {flat:?}"
                );
            }
        }
        assert!(reordered > 0, "no generated map was reordered");
    }

    #[test]
    fn abstract_source_carries_no_original_key_and_is_never_wire_data() {
        let text = Filtered::new(KEY);
        let content = Content::capture(&text).unwrap();
        let Content::Text(leaf) = &content else {
            panic!("not typed text")
        };
        assert!(!leaf
            .fragment
            .source
            .windows(KEY.len())
            .any(|bytes| bytes == KEY.as_bytes()));
        assert!(leaf.fragment.source.contains(&crate::key::ABSTRACT_DIGIT));
        assert_eq!(
            content.value(),
            Value::String(super::super::WITHHELD.into())
        );
        assert_eq!(
            serde_json::to_string(&text).unwrap(),
            serde_json::to_string(super::super::WITHHELD).unwrap()
        );
    }
}
