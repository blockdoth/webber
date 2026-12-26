use core::fmt;
use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet},
    ops::Deref,
    rc::Rc,
};

const READ_BUFFER_SIZE: usize = 8192;

#[derive(Debug)]
pub struct Cache {
    pub string_cache: StringCache,
    pub template_cache: HashMap<String, String>,
}

impl Cache {
    pub fn new() -> Self {
        Self {
            string_cache: StringCache::new(),
            template_cache: HashMap::new(),
        }
    }
}
impl Default for Cache {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct StringCache {
    strings: HashSet<Rc<str>>,
}

#[derive(Debug, Hash, PartialEq, Eq, PartialOrd, Ord, Clone)]
pub struct InternedString(pub Rc<str>);

impl StringCache {
    pub fn new() -> Self {
        StringCache {
            strings: HashSet::new(),
        }
    }

    pub fn intern(&mut self, value: &str) -> InternedString {
        if let Some(s) = self.strings.get(value) {
            return InternedString(Rc::clone(s));
        }
        let string = Rc::from(value);
        self.strings.insert(Rc::clone(&string));
        InternedString(string)
    }

    pub fn get(&self, value: &str) -> Option<InternedString> {
        self.strings
            .get(value)
            .map(|s| InternedString(Rc::clone(s)))
    }
}

impl Default for StringCache {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for InternedString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for InternedString {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InternedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
