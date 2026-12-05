use crate::error::{Error, Result};

/// A half-open address range `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddrRange {
    pub start: u64,
    pub end: u64,
}

impl AddrRange {
    pub fn new(start: u64, end: u64) -> Result<Self> {
        if end < start {
            return Err(Error::OutOfRange(format!(
                "range {start:#x}..{end:#x} is inverted"
            )));
        }
        Ok(Self { start, end })
    }

    pub fn from_size(start: u64, size: u64) -> Self {
        Self {
            start,
            end: start.saturating_add(size),
        }
    }

    pub fn len(&self) -> u64 {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }

    pub fn contains_range(&self, other: &AddrRange) -> bool {
        other.start >= self.start && other.end <= self.end
    }

    pub fn overlaps(&self, other: &AddrRange) -> bool {
        self.start < other.end && other.start < self.end
    }

    pub fn intersect(&self, other: &AddrRange) -> Option<AddrRange> {
        let start = self.start.max(other.start);
        let end = self.end.min(other.end);
        if start < end {
            Some(AddrRange { start, end })
        } else {
            None
        }
    }

    pub fn offset(&self, addr: u64) -> Option<u64> {
        self.contains(addr).then_some(addr - self.start)
    }
}

/// A sorted, merged set of address ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddrRanges(Vec<AddrRange>);

impl AddrRanges {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, range: AddrRange) {
        if range.is_empty() {
            return;
        }
        self.0.push(range);
        self.0.sort();
        let mut merged: Vec<AddrRange> = Vec::with_capacity(self.0.len());
        for r in self.0.drain(..) {
            if let Some(last) = merged.last_mut()
                && r.start <= last.end
            {
                last.end = last.end.max(r.end);
            } else {
                merged.push(r);
            }
        }
        self.0 = merged;
    }

    pub fn contains(&self, addr: u64) -> bool {
        self.0.iter().any(|r| r.contains(addr))
    }

    pub fn ranges(&self) -> &[AddrRange] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_ops() {
        let a = AddrRange::from_size(0x1000, 0x100);
        assert!(a.contains(0x1000));
        assert!(a.contains(0x10ff));
        assert!(!a.contains(0x1100));
        assert_eq!(a.len(), 0x100);
        let b = AddrRange::from_size(0x1080, 0x100);
        assert!(a.overlaps(&b));
        assert_eq!(a.intersect(&b), Some(AddrRange::from_size(0x1080, 0x80)));
        assert!(AddrRange::new(5, 3).is_err());
    }

    #[test]
    fn ranges_merge() {
        let mut set = AddrRanges::new();
        set.insert(AddrRange::from_size(0, 10));
        set.insert(AddrRange::from_size(20, 10));
        set.insert(AddrRange::from_size(5, 20));
        assert_eq!(set.len(), 1);
        assert_eq!(set.ranges()[0], AddrRange::from_size(0, 30));
        assert!(set.contains(25));
        assert!(!set.contains(31));
    }
}
