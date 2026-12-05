use std::collections::BTreeMap;

use serde::Serialize;

/// A named address marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Flag {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl Flag {
    pub fn new(name: impl Into<String>, addr: u64, size: u64) -> Self {
        Self {
            name: name.into(),
            addr,
            size,
            comment: None,
        }
    }
}

/// Named address markers, keyed by name.
#[derive(Debug, Clone, Default)]
pub struct FlagStore {
    flags: BTreeMap<String, Flag>,
}

impl FlagStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, flag: Flag) {
        self.flags.insert(flag.name.clone(), flag);
    }

    pub fn get(&self, name: &str) -> Option<&Flag> {
        self.flags.get(name)
    }

    pub fn remove(&mut self, name: &str) -> Option<Flag> {
        self.flags.remove(name)
    }

    pub fn clear(&mut self) {
        self.flags.clear();
    }

    pub fn list(&self) -> Vec<&Flag> {
        self.flags.values().collect()
    }

    /// Flag covering `addr`, if any.
    pub fn at(&self, addr: u64) -> Option<&Flag> {
        self.flags
            .values()
            .find(|f| addr >= f.addr && addr < f.addr + f.size.max(1))
    }

    pub fn len(&self) -> usize {
        self.flags.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flags.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_store() {
        let mut s = FlagStore::new();
        s.set(Flag::new("main", 0x1000, 0x40));
        assert_eq!(s.get("main").unwrap().addr, 0x1000);
        assert_eq!(s.at(0x1010).unwrap().name, "main");
        assert!(s.at(0x2000).is_none());
        assert!(s.remove("main").is_some());
        assert!(s.is_empty());
    }
}
