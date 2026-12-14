//! Backtrace text handling: split into frames, find frames that are bare addresses, and
//! re-render with symbol names filled in.
//!
//! Accepted input is what `std::backtrace::Backtrace` prints (`  N: name` followed by indented
//! `at file:line` lines), plus bare-address frames of the forms
//!
//! * `N: 0x1a2b3c`
//! * `N: 0x1a2b3c - <unknown>`
//! * `N: module.dll+0x1a2b3c`  (offset taken as-is, no image base subtraction)
//!
//! Addresses are image-relative offsets (RVA / ELF vaddr) unless the report carries `image_base`,
//! which is subtracted from absolute addresses first.

use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    /// The `N` of `N: ...`, when the line had one.
    pub index: Option<String>,
    /// Text after the index.
    pub head: String,
    /// Continuation lines (`at file:line`), verbatim.
    pub details: Vec<String>,
    /// Address to symbolicate; `None` when the frame already carries a symbol name.
    pub addr: Option<Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Addr {
    pub value: u64,
    /// `module+0xoff` form: the value is already image-relative.
    pub relative: bool,
}

/// One resolved source location (inlined callees yield several per address, innermost first).
#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub function: String,
    pub file: Option<String>,
    pub line: u32,
}

fn index_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(\d+):\s?(.*)$").expect("static regex"))
}

fn addr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:(?P<m>[^\s+]+)\+)?0[xX](?P<a>[0-9a-fA-F]{1,16})(?:\s+-\s+<unknown>)?\s*$")
            .expect("static regex")
    })
}

fn parse_addr(head: &str) -> Option<Addr> {
    let caps = addr_re().captures(head.trim())?;
    let value = u64::from_str_radix(&caps["a"], 16).ok()?;
    Some(Addr {
        value,
        relative: caps.name("m").is_some(),
    })
}

pub fn parse(text: &str) -> Vec<Frame> {
    let numbered = text.lines().any(|l| index_re().is_match(l));
    let mut frames: Vec<Frame> = Vec::new();
    for line in text.lines() {
        if numbered {
            if let Some(c) = index_re().captures(line) {
                let head = c[2].trim_end().to_string();
                frames.push(Frame {
                    index: Some(c[1].to_string()),
                    addr: parse_addr(&head),
                    head,
                    details: vec![],
                });
            } else if let Some(last) = frames.last_mut() {
                if !line.trim().is_empty() {
                    last.details.push(line.to_string());
                }
            }
            // lines before the first numbered frame (e.g. a "stack backtrace:" header) are dropped
        } else if !line.trim().is_empty() {
            let head = line.trim().to_string();
            frames.push(Frame {
                index: None,
                addr: parse_addr(&head),
                head,
                details: vec![],
            });
        }
    }
    frames
}

/// Absolute address → image-relative offset, `None` if it cannot be a 32-bit symcache offset.
pub fn relative_offset(addr: Addr, image_base: Option<u64>) -> Option<u32> {
    let rel = match image_base {
        Some(base) if !addr.relative && addr.value >= base => addr.value - base,
        _ => addr.value,
    };
    u32::try_from(rel).ok()
}

/// Render frames back to text. `resolved` maps frame position → locations; frames missing from
/// the map are printed unchanged.
pub fn render(frames: &[Frame], resolved: &HashMap<usize, Vec<Resolved>>) -> String {
    let mut out = String::new();
    for (pos, frame) in frames.iter().enumerate() {
        let prefix = |out: &mut String| {
            if let Some(i) = &frame.index {
                out.push_str(&format!("{i:>4}: "));
            }
        };
        match resolved.get(&pos).filter(|r| !r.is_empty()) {
            Some(locations) => {
                for (n, loc) in locations.iter().enumerate() {
                    if n == 0 {
                        prefix(&mut out);
                    } else {
                        out.push_str(if frame.index.is_some() { "      " } else { "" });
                    }
                    out.push_str(&loc.function);
                    out.push('\n');
                    if let Some(file) = &loc.file {
                        let pad = if frame.index.is_some() { "             " } else { "    " };
                        if loc.line > 0 {
                            out.push_str(&format!("{pad}at {file}:{}\n", loc.line));
                        } else {
                            out.push_str(&format!("{pad}at {file}\n"));
                        }
                    }
                }
            }
            None => {
                prefix(&mut out);
                out.push_str(&frame.head);
                out.push('\n');
                for d in &frame.details {
                    out.push_str(d);
                    out.push('\n');
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const STD: &str = "stack backtrace:\n   0: 0x1109\n   1: lemmata::main\n             at src/main.rs:10:5\n   2: 0x7ff6aa1b2000 - <unknown>\n   3: app.exe+0x1234\n";

    #[test]
    fn parses_std_style_traces() {
        let frames = parse(STD);
        assert_eq!(frames.len(), 4);
        assert_eq!(
            frames[0].addr,
            Some(Addr {
                value: 0x1109,
                relative: false
            })
        );
        assert_eq!(frames[1].addr, None);
        assert_eq!(frames[1].details, vec!["             at src/main.rs:10:5"]);
        assert_eq!(frames[2].addr.unwrap().value, 0x7ff6aa1b2000);
        assert_eq!(
            frames[3].addr,
            Some(Addr {
                value: 0x1234,
                relative: true
            })
        );
    }

    #[test]
    fn parses_unnumbered_address_lists() {
        let frames = parse("0x10\n\n  app+0x20\nsome_function\n");
        assert_eq!(frames.len(), 3);
        assert!(frames.iter().all(|f| f.index.is_none()));
        assert_eq!(frames[2].addr, None);
    }

    #[test]
    fn image_base_is_subtracted_from_absolute_addresses_only() {
        let abs = Addr {
            value: 0x7ff6_0000_1109,
            relative: false,
        };
        assert_eq!(relative_offset(abs, Some(0x7ff6_0000_0000)), Some(0x1109));
        assert_eq!(relative_offset(abs, None), None, "too big for a 32-bit offset");
        let rel = Addr {
            value: 0x1109,
            relative: true,
        };
        assert_eq!(relative_offset(rel, Some(0x7ff6_0000_0000)), Some(0x1109));
        let small = Addr {
            value: 0x1109,
            relative: false,
        };
        assert_eq!(relative_offset(small, Some(0x7ff6_0000_0000)), Some(0x1109));
    }

    #[test]
    fn render_replaces_only_resolved_frames() {
        let frames = parse(STD);
        let mut resolved = HashMap::new();
        resolved.insert(
            0,
            vec![
                Resolved {
                    function: "inner".into(),
                    file: Some("a.c".into()),
                    line: 4,
                },
                Resolved {
                    function: "outer".into(),
                    file: Some("a.c".into()),
                    line: 9,
                },
            ],
        );
        let text = render(&frames, &resolved);
        assert!(text.contains("   0: inner\n             at a.c:4\n      outer\n             at a.c:9\n"));
        assert!(text.contains("   1: lemmata::main\n             at src/main.rs:10:5\n"));
        assert!(text.contains("   2: 0x7ff6aa1b2000 - <unknown>\n"));
        // rendering an untouched trace is stable
        assert_eq!(parse(&render(&frames, &HashMap::new())), frames);
    }
}
