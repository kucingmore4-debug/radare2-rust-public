use serde::{Deserialize, Serialize};

/// Read/write/execute permissions, as a small bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Perm(pub u8);

impl Perm {
    pub const R: Perm = Perm(0b100);
    pub const W: Perm = Perm(0b010);
    pub const X: Perm = Perm(0b001);
    pub const RW: Perm = Perm(0b110);
    pub const RX: Perm = Perm(0b101);
    pub const RWX: Perm = Perm(0b111);

    pub fn read(self) -> bool {
        self.0 & 0b100 != 0
    }
    pub fn write(self) -> bool {
        self.0 & 0b010 != 0
    }
    pub fn exec(self) -> bool {
        self.0 & 0b001 != 0
    }
}

impl std::fmt::Display for Perm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = String::with_capacity(3);
        s.push(if self.read() { 'r' } else { '-' });
        s.push(if self.write() { 'w' } else { '-' });
        s.push(if self.exec() { 'x' } else { '-' });
        write!(f, "{s}")
    }
}

/// A mapping from virtual address to a file offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoMap {
    pub name: String,
    pub vaddr: u64,
    pub paddr: u64,
    pub size: u64,
    pub perm: Perm,
}

impl IoMap {
    pub fn new(name: impl Into<String>, vaddr: u64, paddr: u64, size: u64, perm: Perm) -> Self {
        Self {
            name: name.into(),
            vaddr,
            paddr,
            size,
            perm,
        }
    }

    pub fn contains_vaddr(&self, addr: u64) -> bool {
        addr >= self.vaddr && addr < self.vaddr.saturating_add(self.size)
    }

    pub fn contains_paddr(&self, addr: u64) -> bool {
        addr >= self.paddr && addr < self.paddr.saturating_add(self.size)
    }

    /// Virtual address to file offset, if inside this map.
    pub fn vaddr_to_paddr(&self, addr: u64) -> Option<u64> {
        self.contains_vaddr(addr)
            .then(|| self.paddr + (addr - self.vaddr))
    }

    pub fn paddr_to_vaddr(&self, addr: u64) -> Option<u64> {
        self.contains_paddr(addr)
            .then(|| self.vaddr + (addr - self.paddr))
    }
}

/// Sorted list of maps with address translation.
#[derive(Debug, Clone, Default)]
pub struct MapList(Vec<IoMap>);

impl MapList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, map: IoMap) {
        self.0.push(map);
        self.0.sort_by_key(|m| m.vaddr);
    }

    pub fn maps(&self) -> &[IoMap] {
        &self.0
    }

    pub fn find_by_vaddr(&self, addr: u64) -> Option<&IoMap> {
        self.0.iter().find(|m| m.contains_vaddr(addr))
    }

    pub fn find_by_paddr(&self, addr: u64) -> Option<&IoMap> {
        self.0.iter().find(|m| m.contains_paddr(addr))
    }

    pub fn vaddr_to_paddr(&self, addr: u64) -> Option<u64> {
        self.find_by_vaddr(addr)
            .and_then(|m| m.vaddr_to_paddr(addr))
    }

    pub fn paddr_to_vaddr(&self, addr: u64) -> Option<u64> {
        self.find_by_paddr(addr)
            .and_then(|m| m.paddr_to_vaddr(addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_translate() {
        let mut list = MapList::new();
        list.add(IoMap::new(".text", 0x1000, 0x100, 0x200, Perm::RX));
        list.add(IoMap::new(".data", 0x2000, 0x300, 0x100, Perm::RW));
        assert_eq!(list.vaddr_to_paddr(0x1100), Some(0x200));
        assert_eq!(list.vaddr_to_paddr(0x1200), None);
        assert_eq!(list.paddr_to_vaddr(0x300), Some(0x2000));
        assert_eq!(list.find_by_vaddr(0x2000).unwrap().name, ".data");
        assert_eq!(Perm::RX.to_string(), "r-x");
    }
}
