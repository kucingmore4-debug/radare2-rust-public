use anyhow::{Result, bail};
use clap::Parser;

/// rax2: convert numbers between bases and evaluate expressions.
#[derive(Parser)]
#[command(name = "rax2", version, about)]
struct Args {
    /// Numbers or expressions to convert, e.g. 0x10, 42, 1+2*3.
    #[arg(allow_hyphen_values = true)]
    exprs: Vec<String>,

    /// Convert hex back to raw bytes, written to stdout.
    #[arg(short, long)]
    string: bool,

    /// Convert raw bytes from stdin to hex.
    #[arg(short = 'S', long = "from-hex")]
    from_hex: bool,

    /// Show all forms (decimal, hex, octal, binary, char).
    #[arg(short, long)]
    verbose: bool,
}

/// Recursive-descent evaluator: + - * / % with parentheses.
struct Eval<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
}

impl<'a> Eval<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            chars: s.chars().peekable(),
        }
    }

    fn eval(&mut self) -> Result<i64> {
        let v = self.add_sub()?;
        if self.chars.peek().is_some() {
            bail!("unexpected trailing input");
        }
        Ok(v)
    }

    fn add_sub(&mut self) -> Result<i64> {
        let mut v = self.mul_div()?;
        loop {
            self.skip_ws();
            match self.chars.peek() {
                Some('+') => {
                    self.chars.next();
                    v += self.mul_div()?;
                }
                Some('-') => {
                    self.chars.next();
                    v -= self.mul_div()?;
                }
                _ => break,
            }
        }
        Ok(v)
    }

    fn mul_div(&mut self) -> Result<i64> {
        let mut v = self.atom()?;
        loop {
            self.skip_ws();
            match self.chars.peek() {
                Some('*') => {
                    self.chars.next();
                    v *= self.atom()?;
                }
                Some('/') => {
                    self.chars.next();
                    let d = self.atom()?;
                    if d == 0 {
                        bail!("division by zero");
                    }
                    v /= d;
                }
                Some('%') => {
                    self.chars.next();
                    let d = self.atom()?;
                    if d == 0 {
                        bail!("division by zero");
                    }
                    v %= d;
                }
                _ => break,
            }
        }
        Ok(v)
    }

    fn atom(&mut self) -> Result<i64> {
        self.skip_ws();
        match self.chars.peek() {
            Some('(') => {
                self.chars.next();
                let v = self.add_sub()?;
                self.skip_ws();
                if self.chars.next() != Some(')') {
                    bail!("missing ')'");
                }
                Ok(v)
            }
            Some('-') => {
                self.chars.next();
                Ok(-self.atom()?)
            }
            Some(_) => {
                let mut token = String::new();
                while let Some(&c) = self.chars.peek() {
                    if c.is_alphanumeric() {
                        token.push(c);
                        self.chars.next();
                    } else {
                        break;
                    }
                }
                if token.is_empty() {
                    bail!("expected a number");
                }
                r2util::string::parse_int(&token)
                    .map(|v| v as i64)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))
            }
            None => bail!("unexpected end of expression"),
        }
    }

    fn skip_ws(&mut self) {
        while self.chars.peek().is_some_and(|c| c.is_whitespace()) {
            self.chars.next();
        }
    }
}

fn all_forms(v: i64) -> String {
    let ch = if (0x20..0x7f).contains(&v) {
        format!(" '{}'", v as u8 as char)
    } else {
        String::new()
    };
    format!("{v} 0x{v:x} 0{v:o} 0b{v:b}{ch}")
}

fn to_binary(v: u64) -> String {
    format!("{v:b}b")
}

fn to_ternary(v: u64) -> String {
    if v == 0 {
        return "0t".to_string();
    }
    let mut digits = String::new();
    let mut n = v;
    while n > 0 {
        digits.push(char::from_digit((n % 3) as u32, 10).unwrap());
        n /= 3;
    }
    format!("{}t", digits.chars().rev().collect::<String>())
}

fn from_base_digits(s: &str, radix: u32) -> Result<u64> {
    u64::from_str_radix(s, radix).map_err(|_| anyhow::anyhow!("bad number '{s}'"))
}

fn trim_float(v: f64) -> String {
    let s = format!("{v:.8}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Convert one expression, following the usual prefix/suffix forms:
/// `0x` hex, `b`/`t` binary/ternary out, `B`/`T`/`O` hex to binary,
/// ternary or octal, `b`/`t`/`o`/`d` suffixed inputs, `f`/`g` floats.
fn convert(expr: &str) -> Result<String> {
    let e = expr.trim();
    if let Some(hex) = e.strip_prefix("Fx")
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        let bits = u32::from_str_radix(hex, 16).map_err(|_| anyhow::anyhow!("bad float '{e}'"))?;
        return Ok(format!("{}f", trim_float(f32::from_bits(bits) as f64)));
    }
    if let Some(hex) = e.strip_prefix("Gx")
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        let bits = u16::from_str_radix(hex, 16).map_err(|_| anyhow::anyhow!("bad float '{e}'"))?;
        let f = f32::from_bits((bits as u32) << 16);
        return Ok(trim_float(f as f64));
    }
    if let Some(num) = e.strip_suffix('f')
        && num.contains('.')
        && let Ok(v) = num.parse::<f32>()
    {
        return Ok(format!("Fx{:08x}", v.to_bits()));
    }
    if let Some(num) = e.strip_suffix('g')
        && num.contains('.')
        && let Ok(v) = num.parse::<f32>()
    {
        return Ok(format!("Gx{:04x}", (v.to_bits() >> 16) as u16));
    }
    if let Some(num) = e.strip_prefix('b') {
        let num = num.strip_suffix('d').unwrap_or(num);
        if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
            return Ok(to_binary(from_base_digits(num, 10)?));
        }
    }
    if let Some(num) = e.strip_prefix('t') {
        let num = num.strip_suffix('d').unwrap_or(num);
        if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
            return Ok(to_ternary(from_base_digits(num, 10)?));
        }
    }
    if let Some(hex) = e.strip_prefix("Bx")
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Ok(to_binary(from_base_digits(hex, 16)?));
    }
    if let Some(hex) = e.strip_prefix("Tx")
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Ok(to_ternary(from_base_digits(hex, 16)?));
    }
    if let Some(hex) = e.strip_prefix("Ox")
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Ok(format!("0{:o}", from_base_digits(hex, 16)?));
    }
    if let Some(num) = e.strip_suffix('b')
        && !num.is_empty()
        && num.chars().all(|c| c == '0' || c == '1')
    {
        return Ok(format!("0x{:x}", from_base_digits(num, 2)?));
    }
    if let Some(num) = e.strip_suffix('t')
        && !num.is_empty()
        && num.chars().all(|c| ('0'..='2').contains(&c))
    {
        return Ok(format!("0x{:x}", from_base_digits(num, 3)?));
    }
    if let Some(num) = e.strip_suffix('o')
        && !num.is_empty()
        && num.chars().all(|c| ('0'..='7').contains(&c))
    {
        return Ok(format!("0x{:x}", from_base_digits(num, 8)?));
    }
    if let Some(num) = e.strip_suffix('d')
        && !num.is_empty()
        && num.chars().all(|c| c == '0' || c == '1')
    {
        return Ok(format!("{}", from_base_digits(num, 2)?));
    }
    if e.len() > 1 && e.starts_with('0') && e.chars().all(|c| ('0'..='7').contains(&c)) {
        return Ok(format!("0x{:x}", from_base_digits(e, 8)?));
    }
    let value = Eval::new(e).eval()?;
    let hex_in = e.strip_prefix('-').unwrap_or(e).starts_with("0x")
        || e.strip_prefix('-').unwrap_or(e).starts_with("0X");
    if hex_in {
        Ok(format!("{value}"))
    } else {
        Ok(format!("0x{:x}", value as u64))
    }
}

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    if args.from_hex {
        use std::io::Read;
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        println!("{}", r2util::hex::encode(&buf));
        return Ok(());
    }
    if args.string {
        use std::io::Write;
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        for expr in &args.exprs {
            out.write_all(&r2util::hex::decode(expr)?)?;
        }
        out.flush()?;
        return Ok(());
    }
    if args.exprs.is_empty() {
        bail!("rax2 needs at least one number or expression");
    }
    for expr in &args.exprs {
        if args.verbose {
            let value = Eval::new(expr).eval()?;
            println!("{expr} = {}", all_forms(value));
        } else {
            println!("{}", convert(expr)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluator() {
        assert_eq!(Eval::new("1+2*3").eval().unwrap(), 7);
        assert_eq!(Eval::new("(1+2)*3").eval().unwrap(), 9);
        assert_eq!(Eval::new("0x10 + 1").eval().unwrap(), 17);
        assert_eq!(Eval::new("10 % 3").eval().unwrap(), 1);
        assert!(Eval::new("1/0").eval().is_err());
    }

    #[test]
    fn conversions() {
        assert_eq!(convert("10").unwrap(), "0xa");
        assert_eq!(convert("0xa").unwrap(), "10");
        assert_eq!(convert("1+2*3").unwrap(), "0x7");
        assert_eq!(convert("-77").unwrap(), "0xffffffffffffffb3");
        assert_eq!(convert("3.33f").unwrap(), "Fx40551eb8");
        assert_eq!(convert("Fx40551eb8").unwrap(), "3.32999992f");
        assert_eq!(convert("Fx3f800000").unwrap(), "1f");
        assert_eq!(convert("1.5g").unwrap(), "Gx3fc0");
        assert_eq!(convert("Gx3f80").unwrap(), "1");
        assert_eq!(convert("1100011b").unwrap(), "0x63");
        assert_eq!(convert("35o").unwrap(), "0x1d");
        assert_eq!(convert("b30").unwrap(), "11110b");
        assert_eq!(convert("t42").unwrap(), "1120t");
        assert_eq!(convert("1010d").unwrap(), "10");
        assert_eq!(convert("212t").unwrap(), "0x17");
        assert_eq!(convert("Tx23").unwrap(), "1022t");
        assert_eq!(convert("Ox12").unwrap(), "022");
        assert_eq!(convert("010").unwrap(), "0x8");
    }
}
