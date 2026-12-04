// SPDX-License-Identifier: AGPL-3.0-or-later
//! Decoding Windows process data from ETW: command lines and SIDs. Pure,
//! safe Rust (no Win32 calls) so it's tested on every platform; the input
//! is untrusted (any user chooses their command line).

/// Split a command line into arguments the way `CommandLineToArgvW` and the
/// Microsoft C runtime do: whitespace separates arguments outside quotes;
/// `2n` backslashes before a `"` give `n` backslashes and toggle quoting;
/// `2n+1` give `n` backslashes and a literal `"`; other backslashes are
/// literal; `""` inside quotes is a literal `"`.
pub fn split_command_line(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_arg = false;
    let mut quoted = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut n = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    n += 1;
                }
                in_arg = true;
                if chars.peek() == Some(&'"') {
                    cur.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        chars.next();
                        cur.push('"');
                    }
                } else {
                    cur.extend(std::iter::repeat_n('\\', n));
                }
            }
            '"' => {
                in_arg = true;
                if quoted && chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    quoted = !quoted;
                }
            }
            ' ' | '\t' if !quoted => {
                if in_arg {
                    out.push(std::mem::take(&mut cur));
                    in_arg = false;
                }
            }
            c => {
                in_arg = true;
                cur.push(c);
            }
        }
    }
    if in_arg {
        out.push(cur);
    }
    out
}

/// The `S-1-...` form of the user SID in a kernel process event. The field
/// is a `TOKEN_USER` (a pointer and attributes, two pointers' worth) followed
/// by the SID itself. `None` unless the bytes are exactly one valid SID.
pub fn wbem_sid(bytes: &[u8]) -> Option<String> {
    // 64-bit Windows first; 32-bit layouts have the SID 8 bytes in.
    [16, 8].into_iter().find_map(|skip| sid(bytes.get(skip..)?))
}

/// A binary SID: revision 1, sub-authority count (at most 15), a 48-bit
/// big-endian identifier authority, then that many little-endian u32s.
fn sid(b: &[u8]) -> Option<String> {
    let (&rev, rest) = b.split_first()?;
    let (&count, rest) = rest.split_first()?;
    if rev != 1 || count > 15 || rest.len() != 6 + 4 * usize::from(count) {
        return None;
    }
    let authority = rest[..6].iter().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let mut s = format!("S-1-{authority}");
    for sub in rest[6..].as_chunks::<4>().0 {
        s.push_str(&format!("-{}", u32::from_le_bytes(*sub)));
    }
    Some(s)
}

/// Whether a full executable path names the image a kernel event gave, which
/// is just the file name, cut to 15 bytes by the kernel.
pub fn same_image(path: &str, image: &str) -> bool {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    !image.is_empty()
        && name.len() >= image.len()
        && name.is_char_boundary(image.len())
        && name[..image.len()].eq_ignore_ascii_case(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_split_like_windows() {
        let cases: &[(&str, &[&str])] = &[
            ("", &[]),
            ("   ", &[]),
            ("cmd.exe /c echo hi", &["cmd.exe", "/c", "echo", "hi"]),
            (
                r#""C:\Program Files\x.exe" -a   "b c""#,
                &[r"C:\Program Files\x.exe", "-a", "b c"],
            ),
            (r#"a\\\"b c"#, &[r#"a\"b"#, "c"]),
            (r#""a\\" b"#, &[r"a\", "b"]),
            (r"a\\b c\", &[r"a\\b", r"c\"]),
            (r#""""#, &[""]),
            (r#""a""b""#, &[r#"a"b"#]),
            ("a\tb", &["a", "b"]),
            ("\"unterminated arg", &["unterminated arg"]),
            (
                "vssadmin   delete\tshadows /all",
                &["vssadmin", "delete", "shadows", "/all"],
            ),
        ];
        for (line, want) in cases {
            assert_eq!(split_command_line(line), *want, "{line}");
        }
        // Padding doesn't create empty arguments.
        let padded = format!("x{}y", " ".repeat(100_000));
        assert_eq!(split_command_line(&padded), ["x", "y"]);
    }

    #[test]
    fn sids_are_decoded_strictly() {
        // S-1-5-21-1-2-3-1001 after a 16-byte TOKEN_USER.
        let mut sid = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 1, 2, 3, 1001] {
            sid.extend(sub.to_le_bytes());
        }
        let mut wbem = vec![0xAA; 16];
        wbem.extend(&sid);
        assert_eq!(wbem_sid(&wbem).unwrap(), "S-1-5-21-1-2-3-1001");
        // SYSTEM, 32-bit layout.
        let mut system = vec![0xAA; 8];
        system.extend([1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        assert_eq!(wbem_sid(&system).unwrap(), "S-1-5-18");
        // Truncated, trailing bytes, bad revision, too many sub-authorities.
        assert_eq!(wbem_sid(&wbem[..wbem.len() - 1]), None);
        assert_eq!(wbem_sid(&[wbem.clone(), vec![0]].concat()), None);
        let mut bad = wbem.clone();
        bad[16] = 2;
        assert_eq!(wbem_sid(&bad), None);
        let mut many = vec![0u8; 16];
        many.extend([1u8, 16, 0, 0, 0, 0, 0, 5]);
        many.extend([0u8; 64]);
        assert_eq!(wbem_sid(&many), None);
        assert_eq!(wbem_sid(&[]), None);
    }

    #[test]
    fn images_match_paths() {
        assert!(same_image(r"C:\Windows\System32\cmd.exe", "cmd.exe"));
        assert!(same_image(r"C:\Windows\System32\CMD.EXE", "cmd.exe"));
        // The kernel cuts names to 15 bytes.
        assert!(same_image(
            r"C:\x\averyveryverylongname.exe",
            "averyveryverylo"
        ));
        assert!(!same_image(
            r"C:\Windows\System32\cmd.exe",
            "powershell.exe"
        ));
        assert!(!same_image(r"C:\Windows\System32\cmd.exe", ""));
        assert!(!same_image(r"C:\é\é.exe", "\u{e9}x"));
        assert!(!same_image(r"C:\a\éé", "\u{c3}"));
    }
}
