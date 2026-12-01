/************************************************
SEAL: implemented in Rust
See LICENSE

Port of seal.cpp: the field=value store.

SEAL-C keeps every parameter in a hand-rolled linked list of
`sealfield` nodes (malloc/realloc/free).  That design produced the
SealMove() memory leak described in the review (the old Field
buffer was overwritten without being freed) as well as a logic bug
(if the destination already existed SealMove deleted it and then
returned *without* moving the source).

Here the store is an ordered `Vec` of uniquely-named fields that
owns its data.  Ownership makes leaks and use-after-free impossible,
and every mutating method preserves the "names are unique"
invariant, which is checked by the Kani proofs at the bottom.
************************************************/

use std::borrow::Cow;

/// A field value.  Parsed SEAL records store raw bytes (`Bin`) because a
/// value may legitimately be non-UTF-8 (e.g. `sf=bin` signatures).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealValue {
    Text(String),
    Bin(Vec<u8>),
    U32(u32),
    U64(u64),
}

impl SealValue {
    /// Byte view of the value (numbers are rendered as decimal text).
    pub fn as_bytes(&self) -> Cow<'_, [u8]> {
        match self {
            SealValue::Text(s) => Cow::Borrowed(s.as_bytes()),
            SealValue::Bin(b) => Cow::Borrowed(b.as_slice()),
            SealValue::U32(n) => Cow::Owned(n.to_string().into_bytes()),
            SealValue::U64(n) => Cow::Owned(n.to_string().into_bytes()),
        }
    }

    /// Text view of the value, if it is valid UTF-8.
    pub fn as_text(&self) -> Option<Cow<'_, str>> {
        match self {
            SealValue::Text(s) => Some(Cow::Borrowed(s.as_str())),
            SealValue::Bin(b) => std::str::from_utf8(b).ok().map(Cow::Borrowed),
            SealValue::U32(n) => Some(Cow::Owned(n.to_string())),
            SealValue::U64(n) => Some(Cow::Owned(n.to_string())),
        }
    }

    /// Length in bytes of the value (SealGetSize).
    pub fn len(&self) -> usize {
        match self {
            SealValue::Text(s) => s.len(),
            SealValue::Bin(b) => b.len(),
            SealValue::U32(_) => 4,
            SealValue::U64(_) => 8,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealField {
    pub name: String,
    pub value: SealValue,
}

/// Ordered collection of uniquely named fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealFields {
    pub(crate) items: Vec<SealField>,
}

impl SealFields {
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &SealField> {
        self.items.iter()
    }

    /// SealSearch()
    pub fn find(&self, name: &str) -> Option<&SealField> {
        self.items.iter().find(|f| f.name == name)
    }

    pub fn find_mut(&mut self, name: &str) -> Option<&mut SealField> {
        self.items.iter_mut().find(|f| f.name == name)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.find(name).is_some()
    }

    pub fn get(&self, name: &str) -> Option<&SealValue> {
        self.find(name).map(|f| &f.value)
    }

    /// SealGetBin(): raw bytes of a text or binary field.
    pub fn get_bytes(&self, name: &str) -> Option<&[u8]> {
        match self.get(name)? {
            SealValue::Text(s) => Some(s.as_bytes()),
            SealValue::Bin(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// SealGetText(): the value as UTF-8 text.  Unlike the C version this
    /// can never hand back a dangling or NULL pointer: absence is `None`.
    pub fn get_text(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            SealValue::Text(s) => Some(s.as_str()),
            SealValue::Bin(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    /// SealSet*(): insert or replace (keeps the original position on replace).
    pub fn set(&mut self, name: &str, value: SealValue) {
        if name.is_empty() {
            return;
        }
        match self.find_mut(name) {
            Some(f) => f.value = value,
            None => self.items.push(SealField {
                name: name.to_string(),
                value,
            }),
        }
    }

    pub fn set_text(&mut self, name: &str, value: &str) {
        self.set(name, SealValue::Text(value.to_string()));
    }

    pub fn set_bin(&mut self, name: &str, value: &[u8]) {
        self.set(name, SealValue::Bin(value.to_vec()));
    }

    /// SealAddText(): append to an existing text field (or create it).
    pub fn append_text(&mut self, name: &str, value: &str) {
        match self.find_mut(name) {
            Some(SealField {
                value: SealValue::Text(s),
                ..
            }) => s.push_str(value),
            Some(SealField {
                value: SealValue::Bin(b),
                ..
            }) => b.extend_from_slice(value.as_bytes()),
            Some(f) => f.value = SealValue::Text(value.to_string()),
            None => self.set_text(name, value),
        }
    }

    /// SealDel(): remove a field, returning its value.
    pub fn delete(&mut self, name: &str) -> Option<SealValue> {
        let pos = self.items.iter().position(|f| f.name == name)?;
        Some(self.items.remove(pos).value)
    }

    /// SealMove(): rename `old` to `new`.
    ///
    /// Any existing `new` field is replaced.  This is the behaviour SEAL-C
    /// *intended* (see the comment "remove new location" in seal.cpp); the C
    /// code instead deleted `new` and returned early, and leaked the old
    /// name buffer on the normal path.
    pub fn rename(&mut self, old: &str, new: &str) {
        if old.is_empty() || new.is_empty() || old == new {
            return;
        }
        if !self.contains(old) {
            return; // nothing to move
        }
        self.items.retain(|f| f.name != new);
        if let Some(field) = self.find_mut(old) {
            field.name = new.to_string();
        }
    }

    /// SealCopy(): duplicate `old` as `new` within the same store.
    pub fn copy(&mut self, new: &str, old: &str) {
        if let Some(v) = self.get(old).cloned() {
            self.set(new, v);
        }
    }

    /// SealCopy2(): copy a field from another store.
    pub fn copy_from(&mut self, new: &str, other: &SealFields, old: &str) {
        match other.get(old) {
            Some(v) => self.set(new, v.clone()),
            None => {
                self.delete(new);
            }
        }
    }

    /// Invariant: no two fields share a name.
    pub fn invariant_unique_names(&self) -> bool {
        for (i, a) in self.items.iter().enumerate() {
            for b in &self.items[i + 1..] {
                if a.name == b.name {
                    return false;
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_get_replace() {
        let mut f = SealFields::new();
        f.set_text("a", "1");
        f.set_text("b", "2");
        f.set_text("a", "3");
        assert_eq!(f.get_text("a"), Some("3"));
        assert_eq!(f.len(), 2);
        assert!(f.invariant_unique_names());
    }

    #[test]
    fn rename_replaces_destination() {
        let mut f = SealFields::new();
        f.set_text("old", "x");
        f.set_text("new", "y");
        f.rename("old", "new");
        assert_eq!(f.get_text("new"), Some("x"));
        assert!(f.get("old").is_none());
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn rename_missing_source_keeps_destination() {
        // SEAL-C deleted the destination even when the source did not exist.
        let mut f = SealFields::new();
        f.set_text("new", "y");
        f.rename("missing", "new");
        assert_eq!(f.get_text("new"), Some("y"));
    }

    #[test]
    fn append_and_delete() {
        let mut f = SealFields::new();
        f.append_text("r", "<seal ");
        f.append_text("r", "x=1");
        assert_eq!(f.get_text("r"), Some("<seal x=1"));
        assert_eq!(f.delete("r"), Some(SealValue::Text("<seal x=1".into())));
        assert!(f.is_empty());
    }
}

/// Bounded model-checking harnesses (run with `cargo kani`).
/// These are the proofs described in Section 6.2 of the review.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn two_fields(a: u32, b: u32) -> SealFields {
        SealFields {
            items: vec![
                SealField {
                    name: "a".to_string(),
                    value: SealValue::U32(a),
                },
                SealField {
                    name: "b".to_string(),
                    value: SealValue::U32(b),
                },
            ],
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn rename_preserves_uniqueness() {
        let mut fields = two_fields(kani::any(), kani::any());
        let pick: u8 = kani::any();
        let new = match pick % 3 {
            0 => "a",
            1 => "b",
            _ => "c",
        };
        fields.rename("a", new);
        assert!(fields.invariant_unique_names());
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn rename_moves_value() {
        let va: u32 = kani::any();
        let mut fields = two_fields(va, kani::any());
        fields.rename("a", "b");
        assert!(fields.find("a").is_none());
        assert_eq!(fields.get("b"), Some(&SealValue::U32(va)));
        assert_eq!(fields.len(), 1);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn delete_removes_only_target() {
        let vb: u32 = kani::any();
        let mut fields = two_fields(kani::any(), vb);
        fields.delete("a");
        assert!(fields.find("a").is_none());
        assert_eq!(fields.get("b"), Some(&SealValue::U32(vb)));
        assert!(fields.invariant_unique_names());
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn set_then_find() {
        let v: u32 = kani::any();
        let mut fields = two_fields(kani::any(), kani::any());
        fields.set("b", SealValue::U32(v));
        assert_eq!(fields.get("b"), Some(&SealValue::U32(v)));
        assert_eq!(fields.len(), 2);
        assert!(fields.invariant_unique_names());
    }
}
