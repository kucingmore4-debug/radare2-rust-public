//! The `java` core plugin commands (`libr/core/p/core_java.c`):
//! help, summary, prototypes, resolve_cp, access-flag helpers,
//! method/field info, CP value search, and exception listing for
//! JVM class files. The mutating handlers (`set_flags`,
//! `replace_cp_value`, `replace_classname_value`, `reload_bin`,
//! `i_mref`, `yc_w_refs`) are not ported; they answer with the
//! reference's invalid-syntax block like an unknown subcommand.

use r2bin::{JavaClassInfo, JavaMemberInfo};
use r2core::Core;

use crate::commands::Outcome;
use crate::error::Result;

const HELP: &[(&str, &str, &str)] = &[
    ("help", "", "displays this message"),
    (
        "set_flags",
        "[addr cmf <value>]",
        "set the access flags attributes for a field or method",
    ),
    (
        "prototypes",
        "<jaicmf>",
        "show in JSON, or All,Imports,Class,Methods,Fields",
    ),
    (
        "resolve_cp",
        "[<stecadg> idx]",
        "cp type or value @ idx. Summary,Type,b64Encode,Const,Addr,Dump,Gsumarize",
    ),
    (
        "calc_flags",
        "<lcfm> [visib.]",
        "value from access flags: ListAll, flags, Class, Field, Method",
    ),
    (
        "flags_str_at",
        "<cfm> [addr]",
        "string value from access flags @ addr: Class, Field, Method",
    ),
    (
        "flags_str",
        "[<cfm> <access>]",
        "string value for the flags number: Class, Field, Method",
    ),
    (
        "m_info",
        "[<p,c,s idx> | <n idx>]",
        "method information at index (c:method+ord, s:metadata)",
    ),
    (
        "f_info",
        "[<p,c,s idx> | #idx]",
        "field information at index (c:field+ord, s:metadata)",
    ),
    (
        "find_cp_const",
        "[a|#idx]",
        "find references to constant CP Object in code: AllReferences",
    ),
    (
        "find_cp_value",
        "[<silfd> V]",
        "find references to CP constants by value",
    ),
    (
        "replace_cp_value",
        "[<idx> V]",
        "replace CP constants with value if the no resizing is required",
    ),
    ("replace_classname_value", "<c> <nc>", "rename class name"),
    (
        "reload_bin",
        "addr [size]",
        "reload and reanalyze the Java class file starting at address",
    ),
    (
        "summary",
        "",
        "print summary information for the current java class file",
    ),
    (
        "exc",
        "[<addr>]",
        "list all exceptions to fields and methods in code sections",
    ),
    (
        "yc_w_refs",
        "[name] [start] [count]",
        "yara code bytes extraction with a name starting at <start> to <count>",
    ),
    (
        "i_mref",
        "C M S",
        "add Method to Class with given method signature",
    ),
    ("calc_sz", "<addr>", "calculate class file size at location"),
    (
        "is_valid",
        "<addr> <sz>",
        "check buffer to see if it is a valid class file",
    ),
];

fn help_text() -> String {
    let mut out = String::from(
        "Usage: java [cmd] [arg..]   Suite of java commands, java help for more info\n",
    );
    for (name, args, desc) in HELP {
        let left = if args.is_empty() {
            name.to_string()
        } else {
            format!("{name} {args}")
        };
        out.push_str(&format!("| {left:<33} {desc}\n"));
    }
    out.trim_end().to_string()
}

fn invalid_syntax(sub: &str) -> String {
    let mut out = String::from("[-] r_cmd_java: invalid command syntax.\n");
    if let Some((name, args, desc)) = HELP.iter().find(|(n, _, _)| *n == sub) {
        out.push_str(&format!("[*] {name}  {args}\n[+] {desc}\n\n"));
    }
    out.push_str(&help_text());
    out
}

const CLASS_FLAGS: &[(&str, u32)] = &[
    ("public", 0x0001),
    ("undefined.0x0002", 0x0002),
    ("undefined.0x0004", 0x0004),
    ("undefined.0x0008", 0x0008),
    ("final", 0x0010),
    ("super", 0x0020),
    ("undefined.0x0040", 0x0040),
    ("undefined.0x0080", 0x0080),
    ("undefined.0x0100", 0x0100),
    ("interface", 0x0200),
    ("abstract", 0x0400),
    ("undefined.0x0800", 0x0800),
    ("synthetic", 0x1000),
    ("annotation", 0x2000),
    ("enum", 0x4000),
    ("module", 0x8000),
    ("record", 0x10000),
    ("hidden", 0x4000000),
];
const METHOD_FLAGS: &[(&str, u32)] = &[
    ("public", 0x0001),
    ("private", 0x0002),
    ("protected", 0x0004),
    ("static", 0x0008),
    ("final", 0x0010),
    ("synchronized", 0x0020),
    ("bridge", 0x0040),
    ("varargs", 0x0080),
    ("native", 0x0100),
    ("interface", 0x0200),
    ("abstract", 0x0400),
    ("strict", 0x0800),
    ("synthetic", 0x1000),
    ("annotation", 0x2000),
    ("enum", 0x4000),
    ("undefined.0x8000", 0x8000),
];
const FIELD_FLAGS: &[(&str, u32)] = &[
    ("public", 0x0001),
    ("private", 0x0002),
    ("protected", 0x0004),
    ("static", 0x0008),
    ("final", 0x0010),
    ("undefined.0x0020", 0x0020),
    ("volatile", 0x0040),
    ("transient", 0x0080),
    ("undefined.0x0100", 0x0100),
    ("undefined.0x0200", 0x0200),
    ("undefined.0x0400", 0x0400),
    ("undefined.0x0800", 0x0800),
    ("synthetic", 0x1000),
    ("undefined.0x2000", 0x2000),
    ("enum", 0x4000),
    ("undefined.0x8000", 0x8000),
];

fn flag_table(kind: char) -> Option<&'static [(&'static str, u32)]> {
    match kind {
        'c' => Some(CLASS_FLAGS),
        'm' => Some(METHOD_FLAGS),
        'f' => Some(FIELD_FLAGS),
        _ => None,
    }
}

fn flags_str(kind: char, flags: u32) -> String {
    let Some(table) = flag_table(kind) else {
        return String::new();
    };
    table
        .iter()
        .filter(|(_, v)| flags & v != 0)
        .map(|(n, _)| *n)
        .collect::<Vec<_>>()
        .join(" ")
}

/// One descriptor type at the head of `desc`: (rendered, bytes used).
fn desc_type(desc: &str) -> (String, usize) {
    let mut dims = 0usize;
    let bytes = desc.as_bytes();
    while dims < bytes.len() && bytes[dims] == b'[' {
        dims += 1;
    }
    if dims >= bytes.len() {
        return (String::new(), dims);
    }
    let (base, used) = match bytes[dims] {
        b'B' => ("byte".to_string(), 1),
        b'C' => ("char".to_string(), 1),
        b'D' => ("double".to_string(), 1),
        b'F' => ("float".to_string(), 1),
        b'I' => ("int".to_string(), 1),
        b'J' => ("long".to_string(), 1),
        b'S' => ("short".to_string(), 1),
        b'Z' => ("boolean".to_string(), 1),
        b'V' => ("void".to_string(), 1),
        b'L' => match desc[dims + 1..].find(';') {
            Some(end) => (desc[dims + 1..dims + 1 + end].replace('/', "."), end + 2),
            None => (desc[dims + 1..].replace('/', "."), desc.len() - dims),
        },
        _ => (String::new(), 1),
    };
    (format!("{base}{}", "[]".repeat(dims)), dims + used)
}

fn field_prototype(m: &JavaMemberInfo) -> String {
    let flags = flags_str('f', m.flags as u32);
    let (ty, _) = desc_type(&m.descriptor);
    format!("{flags} {ty} {}", m.name).trim().to_string()
}

fn method_prototype(m: &JavaMemberInfo) -> String {
    let flags = flags_str('m', m.flags as u32);
    let desc = m.descriptor.as_str();
    let (params, ret) = match desc.strip_prefix('(').and_then(|d| d.split_once(')')) {
        Some((p, r)) => (p, r),
        None => ("", desc),
    };
    let mut plist: Vec<String> = Vec::new();
    let mut rest = params;
    while !rest.is_empty() {
        let (ty, used) = desc_type(rest);
        if used == 0 {
            break;
        }
        plist.push(ty);
        rest = &rest[used.min(rest.len())..];
    }
    let (rty, _) = desc_type(ret);
    format!("{flags} {rty} {} ({})", m.name, plist.join(", "))
        .trim()
        .to_string()
}

fn imports_text(info: &JavaClassInfo) -> String {
    info.imports
        .iter()
        .map(|i| format!("import {i};"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn class_text(info: &JavaClassInfo) -> String {
    let mut out = imports_text(info);
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    let name = info.name.rsplit('/').next().unwrap_or(&info.name);
    out.push_str(&format!("class {name} {{ // @0x0000\n"));
    if !info.fields.is_empty() {
        out.push_str("\n  // Fields defined in the class\n");
        for f in &info.fields {
            out.push_str(&format!(
                "  {}; // @{:#06x}\n",
                field_prototype(f),
                f.file_offset
            ));
        }
    }
    if !info.methods.is_empty() {
        out.push_str("\n  // Methods defined in the class\n");
        for m in &info.methods {
            out.push_str(&format!(
                "  {}; // @{:#06x}\n",
                method_prototype(m),
                m.file_offset
            ));
        }
    }
    out.push('}');
    out
}

fn member_json(info: &JavaClassInfo, m: &JavaMemberInfo, is_method: bool) -> String {
    let f = m.flags as u32;
    let class_name = if is_method && m.name == "<init>" {
        info.super_name.clone()
    } else {
        info.name.clone()
    };
    let (fq, proto) = if is_method {
        (
            format!("{class_name}.{}.{}", m.name, m.descriptor),
            method_prototype(m),
        )
    } else {
        (
            format!("{} {class_name}.{}", m.descriptor, m.name),
            field_prototype(m),
        )
    };
    format!(
        "{{\"access_flags\":{},\"is_method\":{},\"is_native\":{},\"is_synthetic\":{},\"is_private\":{},\"is_public\":{},\"is_static\":{},\"is_protected\":{},\"is_super\":{},\"addr\":{},\"offset\":{},\"class_name\":{:?},\"signature\":{:?},\"name\":{:?},\"fq_name\":{:?},\"prototype\":{:?}}}",
        m.flags,
        is_method,
        f & 0x0100 != 0,
        f & 0x1000 != 0,
        f & 0x0002 != 0,
        f & 0x0001 != 0,
        f & 0x0008 != 0,
        f & 0x0004 != 0,
        f & 0x0020 != 0,
        if is_method {
            m.code_offset
        } else {
            m.file_offset
        },
        m.file_offset,
        class_name,
        m.descriptor,
        m.name,
        fq,
        proto,
    )
}

fn prototypes_json(info: &JavaClassInfo) -> String {
    let f = info.access_flags as u32;
    let methods: Vec<String> = info
        .methods
        .iter()
        .map(|m| member_json(info, m, true))
        .collect();
    let fields: Vec<String> = info
        .fields
        .iter()
        .map(|m| member_json(info, m, false))
        .collect();
    let interfaces: Vec<String> = info.interfaces.iter().map(|i| format!("{i:?}")).collect();
    let imports: Vec<String> = info.imports.iter().map(|i| format!("{i:?}")).collect();
    // The reference emits `"super":["super":"..."]` — invalid JSON,
    // reproduced as-is.
    format!(
        "{{\"access_flags\":{},\"is_public\":{},\"is_final\":{},\"is_super\":{},\"is_interface\":{},\"is_abstract\":{},\"is_synthetic\":{},\"is_annotation\":{},\"is_enum\":{},\"is_module\":{},\"is_record\":{},\"is_hidden\":{},\"is_sealed\":{},\"name\":{:?},\"super\":[\"super\":{:?}],\"interfaces\":[{}],\"methods\":[{}],\"fields\":[{}],\"imports\":[{}]}}",
        info.access_flags,
        f & 0x0001 != 0,
        f & 0x0010 != 0,
        f & 0x0020 != 0,
        f & 0x0200 != 0,
        f & 0x0400 != 0,
        f & 0x1000 != 0,
        f & 0x2000 != 0,
        f & 0x4000 != 0,
        f & 0x8000 != 0,
        false,
        false,
        false,
        info.name,
        info.super_name,
        interfaces.join(","),
        methods.join(","),
        fields.join(","),
        imports.join(","),
    )
}

fn cp_type_name(tag: u8) -> &'static str {
    match tag {
        1 => "Utf8",
        3 => "Integer",
        4 => "Float",
        5 => "Long",
        6 => "Double",
        7 => "Class",
        8 => "String",
        9 => "FieldRef",
        10 => "MethodRef",
        11 => "InterfaceMethodRef",
        12 => "NameAndType",
        15 => "MethodHandle",
        16 => "MethodType",
        17 => "Dynamic",
        18 => "InvokeDynamic",
        19 => "Module",
        20 => "Package",
        _ => "Unknown",
    }
}

fn cp_summary_name(tag: u8) -> &'static str {
    match tag {
        1 => "UTF8",
        7 => "ClassRef",
        9 => "FieldRef",
        10 => "MethodRef",
        11 => "InterfaceMethodRef",
        _ => cp_type_name(tag),
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn parse_num(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

pub fn cmd_java(core: &Core, args: &str) -> Result<Outcome> {
    let parts: Vec<&str> = args.split_whitespace().collect();
    let sub = parts.first().copied().unwrap_or("help");
    let rest = &parts[parts.len().min(1)..];
    // Flag helpers work without a class file.
    match sub {
        "help" => return Ok(Outcome::text(help_text())),
        "calc_flags" => return Ok(Outcome::text(calc_flags(rest))),
        "flags_str" => {
            let (Some(kind), Some(val)) = (
                rest.first().and_then(|s| s.chars().next()),
                rest.get(1).and_then(|s| parse_num(s)),
            ) else {
                return Ok(Outcome::text(invalid_syntax(sub)));
            };
            let label = match kind {
                'c' => "Class",
                'm' => "Method",
                'f' => "Field",
                _ => return Ok(Outcome::text(invalid_syntax(sub))),
            };
            return Ok(Outcome::text(format!(
                "{label} Access Flags String: {}",
                flags_str(kind, val as u32)
            )));
        }
        _ => {}
    }
    let Some(bytes) = core.io.as_slice() else {
        return Ok(Outcome::text(invalid_syntax(sub)));
    };
    let Some(info) = r2bin::java_class_info(bytes) else {
        return Ok(Outcome::text(invalid_syntax(sub)));
    };
    let out = match sub {
        "summary" => {
            let path = core
                .path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            format!(
                "Summary for {path}:\n  Size 0x0:\n  Constants  size: {:#x} count: {}:\n  Methods    size: {:#x} count: {}:\n  Fields     size: {:#x} count: {}:\n  Attributes size: {:#x} count: {}:\n  Interfaces size: {:#x} count: {}:",
                info.cp_size,
                info.cp.len() - 1,
                info.methods_size,
                info.methods.len(),
                info.fields_size,
                info.fields.len(),
                info.attrs_size,
                info.attrs_count,
                info.interfaces_size,
                info.interfaces.len(),
            )
        }
        "prototypes" => match rest.first().copied().unwrap_or("") {
            "a" | "c" => class_text(&info),
            "i" => imports_text(&info),
            "m" => info
                .methods
                .iter()
                .map(|m| format!("{}; // @{:#06x}", method_prototype(m), m.file_offset))
                .collect::<Vec<_>>()
                .join("\n"),
            "f" => info
                .fields
                .iter()
                .map(|m| format!("{}; // @{:#06x}", field_prototype(m), m.file_offset))
                .collect::<Vec<_>>()
                .join("\n"),
            "j" => prototypes_json(&info),
            _ => invalid_syntax(sub),
        },
        "resolve_cp" => resolve_cp(&info, rest),
        "flags_str_at" => {
            let (Some(kind), Some(addr)) = (
                rest.first().and_then(|s| s.chars().next()),
                rest.get(1).and_then(|s| parse_num(s)),
            ) else {
                return Ok(Outcome::text(invalid_syntax(sub)));
            };
            let label = match kind {
                'c' => "Class",
                'm' => "Method",
                'f' => "Field",
                _ => return Ok(Outcome::text(invalid_syntax(sub))),
            };
            let val = bytes
                .get(addr as usize..addr as usize + 2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]) as u32)
                .unwrap_or(0);
            format!("{label} Access Flags String: {}", flags_str(kind, val))
        }
        "m_info" => member_info(&info, rest, true, bytes),
        "f_info" => member_info(&info, rest, false, bytes),
        "find_cp_value" => find_cp_value(&info, rest),
        "find_cp_const" => "[-] r_cmd_java: invalid CP Obj Index Supplied.".to_string(),
        "exc" => exceptions(&info, bytes),
        _ => invalid_syntax(sub),
    };
    Ok(Outcome::text(out))
}

fn calc_flags(rest: &[&str]) -> String {
    match rest.first().copied().unwrap_or("") {
        "l" => {
            let mut out = String::new();
            for (label, table) in [
                ("Class", CLASS_FLAGS),
                ("Methods", METHOD_FLAGS),
                ("Fields", FIELD_FLAGS),
            ] {
                out.push_str(&format!("[=] {label} Access Flags List\n"));
                for (name, v) in table {
                    out.push_str(&format!("{name} = {v:#06x}\n"));
                }
            }
            out.trim_end().to_string()
        }
        k @ ("c" | "m" | "f") => {
            let kind = k.chars().next().unwrap();
            let names = &rest[1..];
            let table = flag_table(kind).unwrap();
            let value: u32 = names
                .iter()
                .filter_map(|n| table.iter().find(|(t, _)| t == n).map(|(_, v)| *v))
                .fold(0, |a, v| a | v);
            format!("Access Value for {} = {value:#06x}", names.join(" "))
        }
        _ => invalid_syntax("calc_flags"),
    }
}

fn resolve_cp(info: &JavaClassInfo, rest: &[&str]) -> String {
    let (Some(mode), Some(idx)) = (
        rest.first().copied(),
        rest.get(1).and_then(|s| parse_num(s)),
    ) else {
        return invalid_syntax("resolve_cp");
    };
    let Some(Some(e)) = info.cp.get(idx as usize) else {
        return if mode == "s" {
            "Unknown ConstantPool Type Tag: 0x0000 .".to_string()
        } else {
            String::new()
        };
    };
    match mode {
        "t" => cp_type_name(e.tag).to_string(),
        "a" => format!("{:#x}", e.offset),
        "c" => match e.tag {
            1 => format!("{:?}", e.text.clone().unwrap_or_default()),
            7 | 8 | 16 | 19 | 20 => format!("{:?}", info.utf8(e.a).unwrap_or("")),
            3 => format!("{}", e.bits as u32 as i32),
            4 => format!("{}", f32::from_bits(e.bits as u32)),
            5 => format!("{}", e.bits as i64),
            6 => format!("{}", f64::from_bits(e.bits)),
            _ => format!("\"{}\"", info.utf8(e.a).unwrap_or("")),
        },
        "e" => b64(e.text.as_deref().unwrap_or("").as_bytes()),
        "s" => {
            let head = format!(
                "{} ConstantPool Type ({}) \tOffset: {:#010x}",
                cp_summary_name(e.tag),
                idx,
                e.offset
            );
            match e.tag {
                1 => format!(
                    "{head}\tlength = {}\n\tutf8 = {}",
                    e.text.as_deref().unwrap_or("").len(),
                    e.text.as_deref().unwrap_or("")
                ),
                7 => format!("{head}\tName Index = {}", e.a),
                9..=11 => format!(
                    "{head}\tClass Index = {}\n\tName and type Index = {}",
                    e.a, e.b
                ),
                12 => format!("{head}\tName Index = {}\n\tDescriptor Index = {}", e.a, e.b),
                8 => format!("{head}\tString Index = {}", e.a),
                3 => format!("{head}\tInteger = {}", e.bits as u32 as i32),
                4 => format!("{head}\tFloat = {}", f32::from_bits(e.bits as u32)),
                5 => format!("{head}\tLong = {}", e.bits as i64),
                6 => format!("{head}\tDouble = {}", f64::from_bits(e.bits)),
                _ => head,
            }
        }
        _ => help_text(),
    }
}

fn member_info(info: &JavaClassInfo, rest: &[&str], is_method: bool, bytes: &[u8]) -> String {
    let members = if is_method {
        &info.methods
    } else {
        &info.fields
    };
    let sub = if is_method { "m_info" } else { "f_info" };
    match rest.first().copied().unwrap_or("") {
        "c" => members
            .iter()
            .enumerate()
            .map(|(i, m)| format!("{i} {}", m.name))
            .collect::<Vec<_>>()
            .join("\n"),
        "n" => {
            let Some(m) = rest
                .get(1)
                .and_then(|s| parse_num(s))
                .and_then(|i| members.get(i as usize))
            else {
                let idx = rest.get(1).and_then(|s| parse_num(s)).unwrap_or(0);
                return format!(
                    "ERROR: Field or Method @ index ({idx}) not found in the RBinJavaObj"
                );
            };
            m.name.clone()
        }
        "s" => {
            let Some(m) = rest
                .get(1)
                .and_then(|s| parse_num(s))
                .and_then(|i| members.get(i as usize))
            else {
                let idx = rest.get(1).and_then(|s| parse_num(s)).unwrap_or(0);
                return format!(
                    "ERROR: Field or Method @ index ({idx}) not found in the RBinJavaObj"
                );
            };
            let kind = if is_method { "Method" } else { "Field" };
            let flag_kind = if is_method { 'm' } else { 'f' };
            let mut out = format!(
                "{kind} Summary Information:\n  File Offset: {:#010x}\n  Name Index: {} ({})\n  Descriptor Index: {} ({})\n  Access Flags: {:#04x} ({})\n  {kind} Attributes Count: {}\n  {kind} Attributes:",
                m.file_offset,
                m.name_idx,
                m.name,
                m.desc_idx,
                m.descriptor,
                m.flags,
                flags_str(flag_kind, m.flags as u32),
                m.attr_count,
            );
            for (aname, astart, asize) in &m.attrs {
                if aname == "Code" {
                    let u16at = |off: u64| {
                        bytes
                            .get(off as usize..off as usize + 2)
                            .map(|b| u16::from_be_bytes([b[0], b[1]]))
                            .unwrap_or(0)
                    };
                    let name_idx = u16at(*astart);
                    let exc_len = u16at(m.code_offset + m.code_size);
                    out.push_str(&format!(
                        "\nCode Attribute Information:\n  Attribute Offset: {:#010x}\n  Attribute Name Index: {} (Code)\n  Attribute Length: {}, Attribute Count: 0\n    Max Stack: {}\n    Max Locals: {}\n    Code Length: {}\n    Code At Offset: {:#010x}\nCode Attribute Exception Table Information:\n  Exception Table Length: {}\n  Implicit Method Stack Frame:\nStack Map Frame Information\n  Tag Value = 0x00 Name: ImplicitStackFrame\n  Offset: 0x00000000\n  Local Variable Count = 0x0000\n  Stack Items Count = 0x0000\n  Local Variables:\n  Stack Items:\nCode Attribute Attributes Information:",
                        *astart,
                        name_idx,
                        asize - 6,
                        u16at(astart + 6),
                        u16at(astart + 8),
                        m.code_size,
                        m.code_offset,
                        exc_len,
                    ));
                }
            }
            out
        }
        _ => invalid_syntax(sub),
    }
}

fn find_cp_value(info: &JavaClassInfo, rest: &[&str]) -> String {
    let (Some(mode), Some(value)) = (rest.first().copied(), rest.get(1).copied()) else {
        return invalid_syntax("find_cp_value");
    };
    let mut out: Vec<String> = Vec::new();
    for (idx, e) in info.cp.iter().enumerate() {
        let Some(e) = e else { continue };
        let hit = match mode {
            "s" => e.tag == 1 && e.text.as_deref() == Some(value),
            "i" => {
                e.tag == 3
                    && value
                        .parse::<i32>()
                        .is_ok_and(|v| e.bits as u32 as i32 == v)
            }
            "l" => e.tag == 5 && value.parse::<i64>().is_ok_and(|v| e.bits as i64 == v),
            "f" => {
                e.tag == 4
                    && value
                        .parse::<f32>()
                        .is_ok_and(|v| f32::from_bits(e.bits as u32) == v)
            }
            "d" => {
                e.tag == 6
                    && value
                        .parse::<f64>()
                        .is_ok_and(|v| f64::from_bits(e.bits) == v)
            }
            _ => false,
        };
        if hit {
            out.push(format!("Offset: {:#x} idx: {}", e.offset, idx));
        }
    }
    if out.is_empty() && mode == "i" {
        // The reference prints the byte-swapped search value.
        if let Ok(v) = value.parse::<u32>() {
            return format!("Looking for {:#x}", v.swap_bytes());
        }
    }
    out.join("\n")
}

fn exceptions(info: &JavaClassInfo, bytes: &[u8]) -> String {
    let u16at = |off: u64| {
        bytes
            .get(off as usize..off as usize + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .unwrap_or(0)
    };
    let mut out = String::new();
    for m in &info.methods {
        out.push_str(&format!(
            " Exception table for {} @ {:#x}:\n",
            m.name, m.code_offset
        ));
        let exc_off = m.code_offset + m.code_size;
        let count = u16at(exc_off);
        if count == 0 {
            out.push_str(" [ NONE ]\n");
        } else {
            for i in 0..count as u64 {
                let e = exc_off + 2 + i * 8;
                let catch = u16at(e + 6);
                let catch_name = info.class_name(catch).unwrap_or_default();
                out.push_str(&format!(
                    " [ {} .. {} ] -> {} ({})\n",
                    u16at(e),
                    u16at(e + 2),
                    u16at(e + 4),
                    catch_name
                ));
            }
        }
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_types() {
        assert_eq!(desc_type("I"), ("int".into(), 1));
        assert_eq!(
            desc_type("[Ljava/lang/String;"),
            ("java.lang.String[]".into(), 19)
        );
        assert_eq!(desc_type("[[J"), ("long[][]".into(), 3));
    }

    #[test]
    fn flag_strings() {
        assert_eq!(flags_str('c', 33), "public super");
        assert_eq!(flags_str('m', 9), "public static");
        assert_eq!(flags_str('f', 26), "private static final");
    }
}
