//! Searching: byte patterns, regex, strings, values.

pub mod error;
pub mod pattern;
pub mod regex;
pub mod strings;
pub mod unicode_tables;
pub mod value;

pub use error::{Error, Result};
pub use pattern::Pattern;
pub use regex::Regex;
pub use strings::{ScanConfig, find_strings, pointer_ranges, scan_strings};
pub use value::{SearchValue, search_value};
