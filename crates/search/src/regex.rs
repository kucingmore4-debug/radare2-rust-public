use crate::error::{Error, Result};

/// A small backtracking regex engine over bytes.
///
/// Supports literals, `.`, `* + ?`, `{n}` / `{n,m}`, `[...]`, `[^...]`,
/// `^` / `$`, `|` and `(...)`, plus `\d \w \s \D \W \S` and escaped
/// literals. Matching is bounded by a step budget so hostile patterns
/// cannot loop forever.
#[derive(Debug, Clone)]
pub struct Regex {
    ast: Node,
}

#[derive(Debug, Clone)]
enum Node {
    Empty,
    Byte(u8),
    Any,
    Class {
        negated: bool,
        ranges: Vec<(u8, u8)>,
        classes: Vec<ClassKind>,
    },
    Start,
    End,
    Seq(Vec<Node>),
    Alt(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClassKind {
    Digit,
    Word,
    Space,
}

const MAX_STEPS: u64 = 1_000_000;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_alt(&mut self) -> Result<Node> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some(b'|') {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(Node::Empty))
        } else {
            Ok(Node::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Result<Node> {
        let mut nodes = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'|' || b == b')' {
                break;
            }
            nodes.push(self.parse_repeat()?);
        }
        match nodes.len() {
            0 => Ok(Node::Empty),
            1 => Ok(nodes.pop().unwrap_or(Node::Empty)),
            _ => Ok(Node::Seq(nodes)),
        }
    }

    fn parse_repeat(&mut self) -> Result<Node> {
        let atom = self.parse_atom()?;
        let mut node = atom;
        loop {
            match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    node = Node::Repeat {
                        node: Box::new(node),
                        min: 0,
                        max: None,
                    };
                }
                Some(b'+') => {
                    self.pos += 1;
                    node = Node::Repeat {
                        node: Box::new(node),
                        min: 1,
                        max: None,
                    };
                }
                Some(b'?') => {
                    self.pos += 1;
                    node = Node::Repeat {
                        node: Box::new(node),
                        min: 0,
                        max: Some(1),
                    };
                }
                Some(b'{') => {
                    let save = self.pos;
                    self.pos += 1;
                    match self.parse_counted() {
                        Some((min, max)) => {
                            node = Node::Repeat {
                                node: Box::new(node),
                                min,
                                max,
                            };
                        }
                        None => {
                            // Not a valid counted repeat; treat `{` as literal.
                            self.pos = save;
                            return Ok(Node::Seq(vec![node, Node::Byte(b'{')]));
                        }
                    }
                }
                _ => break,
            }
        }
        Ok(node)
    }

    fn parse_counted(&mut self) -> Option<(u32, Option<u32>)> {
        let mut min = String::new();
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                min.push(b as char);
                self.pos += 1;
            } else {
                break;
            }
        }
        if min.is_empty() {
            return None;
        }
        let min: u32 = min.parse().ok()?;
        match self.peek() {
            Some(b'}') => {
                self.pos += 1;
                Some((min, Some(min)))
            }
            Some(b',') => {
                self.pos += 1;
                let mut max = String::new();
                while let Some(b) = self.peek() {
                    if b.is_ascii_digit() {
                        max.push(b as char);
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.peek() != Some(b'}') {
                    return None;
                }
                self.pos += 1;
                if max.is_empty() {
                    Some((min, None))
                } else {
                    Some((min, max.parse().ok()))
                }
            }
            _ => None,
        }
    }

    fn parse_atom(&mut self) -> Result<Node> {
        match self.next() {
            Some(b'.') => Ok(Node::Any),
            Some(b'^') => Ok(Node::Start),
            Some(b'$') => Ok(Node::End),
            Some(b'(') => {
                let inner = self.parse_alt()?;
                if self.next() != Some(b')') {
                    return Err(Error::InvalidRegex("unbalanced '('".into()));
                }
                Ok(inner)
            }
            Some(b'[') => self.parse_class(),
            Some(b'\\') => self.parse_escape(),
            Some(b) => Ok(Node::Byte(b)),
            None => Err(Error::InvalidRegex("unexpected end of pattern".into())),
        }
    }

    fn parse_escape(&mut self) -> Result<Node> {
        match self.next() {
            Some(b'd') => Ok(class_node(false, vec![], vec![ClassKind::Digit])),
            Some(b'w') => Ok(class_node(false, vec![], vec![ClassKind::Word])),
            Some(b's') => Ok(class_node(false, vec![], vec![ClassKind::Space])),
            Some(b'D') => Ok(class_node(true, vec![], vec![ClassKind::Digit])),
            Some(b'W') => Ok(class_node(true, vec![], vec![ClassKind::Word])),
            Some(b'S') => Ok(class_node(true, vec![], vec![ClassKind::Space])),
            Some(b'n') => Ok(Node::Byte(b'\n')),
            Some(b'r') => Ok(Node::Byte(b'\r')),
            Some(b't') => Ok(Node::Byte(b'\t')),
            Some(b'x') => {
                let hi = self
                    .next()
                    .ok_or_else(|| Error::InvalidRegex("bad \\x escape".into()))?;
                let lo = self
                    .next()
                    .ok_or_else(|| Error::InvalidRegex("bad \\x escape".into()))?;
                let h = hex_val(hi).ok_or_else(|| Error::InvalidRegex("bad \\x escape".into()))?;
                let l = hex_val(lo).ok_or_else(|| Error::InvalidRegex("bad \\x escape".into()))?;
                Ok(Node::Byte((h << 4) | l))
            }
            Some(b) => Ok(Node::Byte(b)),
            None => Err(Error::InvalidRegex("trailing backslash".into())),
        }
    }

    fn parse_class(&mut self) -> Result<Node> {
        let mut negated = false;
        if self.peek() == Some(b'^') {
            negated = true;
            self.pos += 1;
        }
        let mut ranges = Vec::new();
        let mut classes = Vec::new();
        let mut first = true;
        loop {
            let b = match self.next() {
                Some(b']') if !first => break,
                Some(b) => b,
                None => return Err(Error::InvalidRegex("unclosed '['".into())),
            };
            first = false;
            let lo = if b == b'\\' {
                match self.next() {
                    Some(b'd') => {
                        classes.push(ClassKind::Digit);
                        continue;
                    }
                    Some(b'w') => {
                        classes.push(ClassKind::Word);
                        continue;
                    }
                    Some(b's') => {
                        classes.push(ClassKind::Space);
                        continue;
                    }
                    Some(b'n') => b'\n',
                    Some(b'r') => b'\r',
                    Some(b't') => b'\t',
                    Some(other) => other,
                    None => return Err(Error::InvalidRegex("trailing backslash".into())),
                }
            } else {
                b
            };
            if self.peek() == Some(b'-')
                && self.bytes.get(self.pos + 1) != Some(&b']')
                && self.bytes.get(self.pos + 1).is_some()
            {
                self.pos += 1;
                let hi = self.next().unwrap_or(b'-');
                ranges.push((lo, hi));
            } else {
                ranges.push((lo, lo));
            }
        }
        Ok(class_node(negated, ranges, classes))
    }
}

fn class_node(negated: bool, ranges: Vec<(u8, u8)>, classes: Vec<ClassKind>) -> Node {
    Node::Class {
        negated,
        ranges,
        classes,
    }
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn class_matches(kind: ClassKind, b: u8) -> bool {
    match kind {
        ClassKind::Digit => b.is_ascii_digit(),
        ClassKind::Word => b.is_ascii_alphanumeric() || b == b'_',
        ClassKind::Space => b.is_ascii_whitespace(),
    }
}

impl Node {
    fn matches_byte(&self, b: u8) -> bool {
        match self {
            Node::Byte(x) => *x == b,
            Node::Any => true,
            Node::Class {
                negated,
                ranges,
                classes,
            } => {
                let inside = ranges.iter().any(|&(lo, hi)| b >= lo && b <= hi)
                    || classes.iter().any(|&k| class_matches(k, b));
                inside != *negated
            }
            _ => false,
        }
    }

    /// Minimum bytes this node can consume; used to prune impossible starts.
    fn min_len(&self) -> usize {
        match self {
            Node::Empty | Node::Start | Node::End => 0,
            Node::Byte(_) | Node::Any | Node::Class { .. } => 1,
            Node::Seq(nodes) => nodes.iter().map(Node::min_len).sum(),
            Node::Alt(branches) => branches.iter().map(Node::min_len).min().unwrap_or(0),
            Node::Repeat { node, min, .. } => node.min_len() * (*min as usize),
        }
    }
}

struct Matcher<'a> {
    data: &'a [u8],
    steps: u64,
}

impl<'a> Matcher<'a> {
    fn tick(&mut self) -> Result<()> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(Error::StepLimit);
        }
        Ok(())
    }

    /// Match `node` at `pos`, calling `cont` with each end position.
    fn match_node(
        &mut self,
        node: &Node,
        pos: usize,
        cont: &mut dyn FnMut(&mut Self, usize) -> Result<Option<usize>>,
    ) -> Result<Option<usize>> {
        self.tick()?;
        match node {
            Node::Empty => cont(self, pos),
            Node::Byte(_) | Node::Any | Node::Class { .. } => {
                if pos < self.data.len() && node.matches_byte(self.data[pos]) {
                    cont(self, pos + 1)
                } else {
                    Ok(None)
                }
            }
            Node::Start => {
                if pos == 0 {
                    cont(self, pos)
                } else {
                    Ok(None)
                }
            }
            Node::End => {
                if pos == self.data.len() {
                    cont(self, pos)
                } else {
                    Ok(None)
                }
            }
            Node::Seq(nodes) => self.match_seq(nodes, 0, pos, cont),
            Node::Alt(branches) => {
                for branch in branches {
                    if let Some(end) = self.match_node(branch, pos, cont)? {
                        return Ok(Some(end));
                    }
                }
                Ok(None)
            }
            Node::Repeat {
                node: inner,
                min,
                max,
            } => self.match_repeat(inner, *min, *max, 0, pos, cont),
        }
    }

    fn match_seq(
        &mut self,
        nodes: &[Node],
        idx: usize,
        pos: usize,
        cont: &mut dyn FnMut(&mut Self, usize) -> Result<Option<usize>>,
    ) -> Result<Option<usize>> {
        if idx == nodes.len() {
            return cont(self, pos);
        }
        let rest = &nodes[idx..];
        let node = &nodes[idx];
        // Clone the tail handling into a closure-free recursion via a helper.
        self.match_node(node, pos, &mut |m, next| m.match_seq(rest, 1, next, cont))
    }

    fn match_repeat(
        &mut self,
        inner: &Node,
        min: u32,
        max: Option<u32>,
        count: u32,
        pos: usize,
        cont: &mut dyn FnMut(&mut Self, usize) -> Result<Option<usize>>,
    ) -> Result<Option<usize>> {
        // Greedy: try to consume more first, then fall back.
        if max.is_none_or(|m| count < m) {
            // Avoid infinite loops on empty-width repeats.
            let before = pos;
            if let Some(end) = self.match_node(inner, pos, &mut |m, next| {
                if next == before {
                    // Empty match: stop consuming.
                    return m.match_repeat_tail(inner, min, max, count + 1, next, cont);
                }
                m.match_repeat(inner, min, max, count + 1, next, cont)
            })? {
                return Ok(Some(end));
            }
        }
        self.match_repeat_tail(inner, min, max, count, pos, cont)
    }

    fn match_repeat_tail(
        &mut self,
        _inner: &Node,
        min: u32,
        _max: Option<u32>,
        count: u32,
        pos: usize,
        cont: &mut dyn FnMut(&mut Self, usize) -> Result<Option<usize>>,
    ) -> Result<Option<usize>> {
        if count >= min {
            cont(self, pos)
        } else {
            Ok(None)
        }
    }
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Self> {
        let mut p = Parser {
            bytes: pattern.as_bytes(),
            pos: 0,
        };
        let ast = p.parse_alt()?;
        if p.pos != pattern.len() {
            return Err(Error::InvalidRegex("unexpected trailing characters".into()));
        }
        Ok(Self { ast })
    }

    /// Match at the start of `data`; returns the end offset of the match.
    pub fn match_at(&self, data: &[u8], start: usize) -> Result<Option<usize>> {
        let mut m = Matcher { data, steps: 0 };
        m.match_node(&self.ast, start, &mut |_, end| Ok(Some(end)))
    }

    /// Leftmost match anywhere in `data`, as (start, end) offsets.
    pub fn find(&self, data: &[u8]) -> Result<Option<(u64, u64)>> {
        for start in 0..=data.len() {
            if data.len() - start < self.ast.min_len() {
                break;
            }
            if let Some(end) = self.match_at(data, start)? {
                return Ok(Some((start as u64, end as u64)));
            }
        }
        Ok(None)
    }

    /// All non-overlapping matches, in order.
    pub fn find_all(&self, data: &[u8]) -> Result<Vec<(u64, u64)>> {
        let mut out = Vec::new();
        let mut start = 0usize;
        while start <= data.len() {
            if data.len() - start < self.ast.min_len() {
                break;
            }
            match self.match_at(data, start)? {
                Some(end) => {
                    out.push((start as u64, end as u64));
                    start = if end > start { end } else { start + 1 };
                }
                None => start += 1,
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(pat: &str, data: &[u8]) -> Vec<(u64, u64)> {
        Regex::new(pat).unwrap().find_all(data).unwrap()
    }

    #[test]
    fn regex_basics() {
        assert_eq!(find("hello", b"say hello world"), vec![(4, 9)]);
        assert_eq!(find("h.llo", b"hello hallo"), vec![(0, 5), (6, 11)]);
        assert_eq!(find("ab*c", b"ac abc abbc"), vec![(0, 2), (3, 6), (7, 11)]);
        assert_eq!(find("ab+c", b"ac abc abbc"), vec![(3, 6), (7, 11)]);
        assert_eq!(
            find("colou?r", b"color colour colouur"),
            vec![(0, 5), (6, 12)]
        );
        assert_eq!(find("[0-9]+", b"a12 b345"), vec![(1, 3), (5, 8)]);
        assert_eq!(find("[^0-9]+", b"a12b"), vec![(0, 1), (3, 4)]);
        assert_eq!(find("^abc", b"abc abc"), vec![(0, 3)]);
        assert_eq!(find("abc$", b"abc abc"), vec![(4, 7)]);
        assert_eq!(
            find("a{2,3}", b"a aa aaa aaaa"),
            vec![(2, 4), (5, 8), (9, 12)]
        );
        assert_eq!(
            find("(ab|cd)+", b"ab cd abcd"),
            vec![(0, 2), (3, 5), (6, 10)]
        );
        assert_eq!(find(r"\d+", b"a1b22"), vec![(1, 2), (3, 5)]);
        assert_eq!(find(r"\w+", b"a b_c"), vec![(0, 1), (2, 5)]);
        assert_eq!(find(r"a\x41b", b"aAb"), vec![(0, 3)]);
    }

    #[test]
    fn regex_errors() {
        assert!(Regex::new("(").is_err());
        assert!(Regex::new("[abc").is_err());
        assert!(Regex::new("a\\").is_err());
    }

    #[test]
    fn regex_step_limit() {
        // Catastrophic backtracking pattern on a long non-matching input.
        let re = Regex::new("(a+)+$").unwrap();
        let mut data = vec![b'a'; 200];
        data.push(b'b');
        assert!(re.find(&data).is_err());
    }
}
