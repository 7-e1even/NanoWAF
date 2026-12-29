use crate::normalize::truncate;
use crate::types::{Finding, Layer, Severity};

/// Industrial-grade OS Command Injection / RCE & CLI Argument Injection semantic analyzer (V2).
///
/// Key guarantees:
/// - Handles shell quoting/backslash deobfuscation, `${IFS}`, brace expansion `{cmd,arg}`,
///   wildcard path idioms, subshell `$()` / backticks, and dangerous CLI argument injection.
/// - Enforces strict shell token & redirection grammar so high-entropy packed telemetry blobs
///   (e.g. Akamai `sensor_data` containing `|nc>oLjPc).#ka0...`) NEVER cause false positives!
pub fn inspect_rce(location: &str, input: &str) -> Option<Finding> {
    if input.len() < 3 {
        return None;
    }

    let lower = input.to_ascii_lowercase();

    // 1. High-confidence reverse shell, script one-liner, and CLI argument injection idioms
    for (needle, rule_id, desc) in [
        ("/dev/tcp/", "L1-RCE-DEVTCP", "Bash /dev/tcp reverse shell idiom"),
        ("/dev/udp/", "L1-RCE-DEVUDP", "Bash /dev/udp reverse shell idiom"),
        ("${ifs}", "L1-RCE-IFS", "Shell ${IFS} whitespace bypass token"),
        ("$ifs", "L1-RCE-IFS", "Shell $IFS whitespace bypass token"),
        ("bash -i", "L1-RCE-REVSHELL", "Interactive bash reverse shell"),
        ("sh -i", "L1-RCE-REVSHELL", "Interactive sh reverse shell"),
        ("nc -e ", "L1-RCE-NETCAT", "Netcat -e reverse shell execution"),
        ("ncat -e ", "L1-RCE-NETCAT", "Ncat -e reverse shell execution"),
        ("mkfifo /tmp/", "L1-RCE-MKFIFO", "Named pipe reverse shell idiom"),
        ("base64 -d", "L1-RCE-B64PIPE", "Shell base64 decode execution chain"),
        ("base64 --decode", "L1-RCE-B64PIPE", "Shell base64 decode execution chain"),
        ("python -c ", "L1-RCE-PY", "Inline Python one-liner execution"),
        ("python3 -c ", "L1-RCE-PY", "Inline Python3 one-liner execution"),
        ("perl -e ", "L1-RCE-PERL", "Inline Perl one-liner execution"),
        ("php -r ", "L1-RCE-PHP", "Inline PHP CLI execution"),
        ("powershell -enc", "L1-RCE-PS", "Encoded PowerShell execution"),
        ("powershell -e ", "L1-RCE-PS", "Encoded PowerShell execution"),
        ("powershell -w hidden", "L1-RCE-PS", "Hidden PowerShell execution"),
        ("cmd.exe /c", "L1-RCE-CMD", "Windows cmd.exe /c execution"),
        ("cmd /c ", "L1-RCE-CMD", "Windows cmd /c execution"),
        ("certutil -urlcache", "L1-RCE-LOLBIN", "Windows certutil download LOLBin"),
        ("mshta http", "L1-RCE-LOLBIN", "Windows mshta remote execution"),
        ("/???/", "L1-RCE-WILDCARD", "POSIX wildcard command obfuscation (`/???/...`)"),
        (
            "--open-files-in-pager=",
            "L1-RCE-ARG-INJ",
            "Git/CLI `--open-files-in-pager=` command argument injection",
        ),
        (
            "--upload-pack=",
            "L1-RCE-ARG-INJ",
            "Git `--upload-pack=` command argument injection",
        ),
        (
            "--checkpoint-action=exec=",
            "L1-RCE-ARG-INJ",
            "Tar `--checkpoint-action=exec=` command argument injection",
        ),
        (
            "-oproxycommand=",
            "L1-RCE-ARG-INJ",
            "SSH `-oProxyCommand=` command argument injection",
        ),
        (
            "-tvtt=",
            "L1-RCE-ARG-INJ",
            "Archive/Zip `-TvTT=` test-command argument injection",
        ),
    ] {
        if lower.contains(needle) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "rce".into(),
                rule_id: rule_id.into(),
                severity: Severity::Critical,
                score: 95,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: desc.into(),
                token_trace: Some(format!("idiom={needle}")),
            });
        }
    }

    // 1.5 Brace expansion shell bypass: `{cat,/etc/passwd}`, `{curl,http://...}`, `{bash,-i}`
    if let Some(cmd) = detect_brace_expansion_cmd(&lower) {
        return Some(Finding {
            layer: Layer::L1WebSemantic,
            category: "rce".into(),
            rule_id: "L1-RCE-BRACE-EXP".into(),
            severity: Severity::Critical,
            score: 90,
            location: location.into(),
            matched_sample: truncate(input, 120),
            explanation: format!("Shell brace-expansion command `{cmd}` detected"),
            token_trace: Some(format!("brace_cmd={cmd}")),
        });
    }

    // 1.6 Direct `system('cmd ...')` / `system("cmd ...")` execution call (e.g. Gnuplot/OpenTSDB/Perl/PHP RCE)
    if let Some(pos) = lower.find("system('").or_else(|| lower.find("system(\"")) {
        let inner = &lower[pos + 8..];
        if let Some(matched) = match_shell_command(inner.trim_start()) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "rce".into(),
                rule_id: "L1-RCE-SYSTEM-CALL".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(&input[pos..], 120),
                explanation: format!("Inline `system(...)` call executing `{matched}` detected"),
                token_trace: Some(format!("system_cmd={matched}")),
            });
        }
    }

    // 2. Command substitution `$(cmd ...)` or backticks `` `cmd ...` ``
    if let Some(cmd) = extract_command_substitution(&lower) {
        if let Some(matched) = match_shell_command(&cmd) {
            return Some(Finding {
                layer: Layer::L1WebSemantic,
                category: "rce".into(),
                rule_id: "L1-RCE-SUBSHELL".into(),
                severity: Severity::Critical,
                score: 90,
                location: location.into(),
                matched_sample: truncate(input, 120),
                explanation: format!("Shell command substitution executing `{matched}` detected"),
                token_trace: Some(format!("subshell_cmd={matched}")),
            });
        }
    }

    // 3. Chained command separators: `;`, `|`, `||`, `&&`, `\n`
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let sep_len = if bytes[i] == b';' || bytes[i] == b'\n' {
            1
        } else if bytes[i] == b'|' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                2
            } else {
                1
            }
        } else if bytes[i] == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&' {
            2
        } else {
            0
        };

        if sep_len > 0 {
            let sep = &lower[i..i + sep_len];
            let after = lower[i + sep_len..].trim_start();
            if let Some(matched) = match_shell_command(after) {
                let looks_like_shell = sep != "\n" || has_shell_arg_pattern(after, matched);
                if looks_like_shell {
                    return Some(Finding {
                        layer: Layer::L1WebSemantic,
                        category: "rce".into(),
                        rule_id: "L1-RCE-CHAIN".into(),
                        severity: Severity::Critical,
                        score: 85,
                        location: location.into(),
                        matched_sample: truncate(&input[i..], 120),
                        explanation: format!(
                            "Shell command chaining (`{sep} {matched}`) detected"
                        ),
                        token_trace: Some(format!("sep={sep:?} cmd={matched}")),
                    });
                }
            }
            i += sep_len;
        } else {
            i += 1;
        }
    }

    None
}

fn detect_brace_expansion_cmd(lower: &str) -> Option<&'static str> {
    let mut start = 0;
    while let Some(rel) = lower[start..].find('{') {
        let open = start + rel;
        if let Some(end_rel) = lower[open + 1..].find('}') {
            let inner = &lower[open + 1..open + 1 + end_rel];
            if inner.len() <= 128 && !inner.contains(':') && !inner.contains('"') {
                if let Some((first, rest)) = inner.split_once(',') {
                    let cmd = first.trim();
                    let arg = rest.trim();
                    if matches!(
                        cmd,
                        "cat"
                            | "curl"
                            | "wget"
                            | "bash"
                            | "sh"
                            | "nc"
                            | "python"
                            | "python3"
                            | "perl"
                            | "php"
                            | "touch"
                            | "rm"
                            | "chmod"
                            | "id"
                            | "ls"
                            | "uname"
                    ) && (arg.starts_with('/')
                        || arg.starts_with('-')
                        || arg.starts_with("http://")
                        || arg.starts_with("https://"))
                    {
                        return Some(match_known_cmd_name(cmd)?);
                    }
                }
            }
            start = open + 1 + end_rel + 1;
        } else {
            break;
        }
    }
    None
}

fn extract_command_substitution(s: &str) -> Option<String> {
    if let Some(pos) = s.find("$(") {
        let rest = &s[pos + 2..];
        if let Some(end) = rest.find(')') {
            return Some(rest[..end].trim().to_string());
        }
    }
    if let Some(pos) = s.find('`') {
        let rest = &s[pos + 1..];
        if let Some(end) = rest.find('`') {
            let inner = rest[..end].trim();
            if !inner.is_empty() {
                return Some(inner.to_string());
            }
        }
    }
    None
}

fn match_known_cmd_name(cmd: &str) -> Option<&'static str> {
    const COMMANDS: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "csh",
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "python",
        "python2",
        "python3",
        "perl",
        "ruby",
        "php",
        "node",
        "lua",
        "whoami",
        "uname",
        "id",
        "cat",
        "tac",
        "nl",
        "head",
        "tail",
        "ls",
        "dir",
        "pwd",
        "env",
        "printenv",
        "chmod",
        "chown",
        "rm",
        "cp",
        "mv",
        "mkdir",
        "touch",
        "tee",
        "dd",
        "base64",
        "xxd",
        "nslookup",
        "dig",
        "ping",
        "telnet",
        "awk",
        "gawk",
        "sed",
        "find",
        "xargs",
        "nohup",
        "mkfifo",
        "busybox",
        "tftp",
        "scp",
        "ssh",
        "crontab",
        "gcc",
        "echo",
        "printf",
        "ifconfig",
        "netstat",
        "powershell",
        "pwsh",
        "certutil",
        "bitsadmin",
        "mshta",
        "wmic",
        "rundll32",
        "sleep",
    ];
    COMMANDS.iter().copied().find(|&c| c == cmd)
}

/// Validate that a shell redirection target (`> /tmp/out` or `>shell.php`) is a clean POSIX path,
/// NOT random packed telemetry noise like `>oLjPc).#ka0vw7yOwc7W$rAv...`.
fn is_valid_redir_target(after_redir: &str) -> bool {
    let t = after_redir.trim_start_matches(['>', '<', '&', ' ', '\t']);
    let tok = t
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&'))
        .next()
        .unwrap_or("");
    if tok.is_empty() || tok.len() > 128 {
        return false;
    }
    tok.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~' | b'$')
    })
}

fn match_shell_command(fragment: &str) -> Option<&'static str> {
    let raw_token = fragment
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | '>' | '<' | ')'))
        .next()?;

    if raw_token.is_empty() || raw_token.len() > 64 {
        return None;
    }

    if raw_token.contains("://") || raw_token.contains('=') {
        return None;
    }
    // De-obfuscate quote, backslash, and empty shell expansion tricks (`c'a't`, `c\at`, `wh``oami`, `c$()at`, `w$@hoami`)
    let stripped_empty = raw_token
        .replace("``", "")
        .replace("$()", "")
        .replace("$@", "")
        .replace("$*", "")
        .replace("${}", "");
    let unescaped: String = stripped_empty
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    let cmd = if unescaped.starts_with('/') || unescaped.starts_with("./") {
        unescaped.rsplit('/').next().unwrap_or(&unescaped)
    } else if unescaped.contains('/') {
        return None;
    } else {
        unescaped.as_str()
    };

    let matched = match_known_cmd_name(cmd)?;

    // Inspect exact delimiter immediately following the command token!
    let immediate_after = &fragment[raw_token.len()..];

    // Guard against random packed telemetry like `|nc>oLjPc).#ka0vw7y...`:
    // If immediately followed by `>` or `<` with NO whitespace, require a valid POSIX path target!
    if immediate_after.starts_with('>') || immediate_after.starts_with('<') {
        if !is_valid_redir_target(immediate_after) {
            return None;
        }
    }

    // Commands that are valid with zero arguments (`id`, `whoami`, `uname`, `ls`, `dir`, `pwd`, `env`)
    let no_arg_ok = matches!(
        matched,
        "id" | "whoami" | "uname" | "ls" | "dir" | "pwd" | "env" | "printenv"
    );

    // Network commands that commonly take a domain/hostname or IP (`ping host.example`, `dig x.y`, `nslookup x.y`)
    let net_host_cmd = matches!(
        matched,
        "ping" | "dig" | "nslookup" | "nc" | "ncat" | "netcat" | "curl" | "wget" | "telnet" | "ssh"
    );

    // For short/ambiguous commands (including `touch`, `nc`, `sh`, `cp`, `mv`, `dd`, `echo`, etc.),
    // enforce strict shell-argument syntax so User-Agent (`; Touch; rv:11.0`) & random telemetry NEVER trigger FPs!
    if matches!(
        matched,
        "id" | "cat"
            | "ls"
            | "dir"
            | "find"
            | "sleep"
            | "head"
            | "tail"
            | "env"
            | "nc"
            | "sh"
            | "cp"
            | "mv"
            | "dd"
            | "rm"
            | "touch"
            | "tee"
            | "echo"
            | "printf"
            | "pwd"
            | "nl"
            | "tac"
            | "sed"
            | "awk"
            | "dig"
            | "nslookup"
            | "ssh"
            | "scp"
            | "lua"
            | "gcc"
            | "ping"
    ) {
        let rest = immediate_after.trim_start();
        let has_ws_before_arg = immediate_after
            .chars()
            .next()
            .map(|c| c.is_ascii_whitespace())
            .unwrap_or(false);
        let first_arg = rest
            .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&'))
            .next()
            .unwrap_or("");
        let looks_like_hostname_arg = net_host_cmd
            && has_ws_before_arg
            && first_arg.contains('.')
            && first_arg.len() >= 4
            && first_arg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'/'));

        if (no_arg_ok
            && (rest.is_empty()
                || rest.starts_with('|')
                || rest.starts_with(';')
                || rest.starts_with('&')))
            || rest.starts_with('-')
            || rest.starts_with('/')
            || rest.starts_with("./")
            || rest.starts_with("../")
            || rest.starts_with('$')
            || rest.starts_with('\'')
            || rest.starts_with('"')
            || ((rest.starts_with('>') || rest.starts_with('<')) && is_valid_redir_target(rest))
            || looks_like_hostname_arg
            || (matches!(matched, "sleep" | "ping" | "nc")
                && has_ws_before_arg
                && rest
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false))
        {
            return Some(matched);
        }
        return None;
    }

    Some(matched)
}

fn has_shell_arg_pattern(after: &str, cmd: &str) -> bool {
    let rest = after.strip_prefix(cmd).unwrap_or("").trim_start();
    rest.starts_with('-')
        || rest.starts_with('/')
        || rest.contains("http://")
        || rest.contains("https://")
        || rest.contains('|')
        || rest.contains("/etc/")
        || rest.contains("/tmp/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rce_coverage_and_zero_telemetry_fp() {
        for atk in [
            "127.0.0.1;cat /etc/passwd",
            "aaa|touch /tmp/test_file;",
            "x; {cat,/etc/passwd}",
            "name=-TvTT=id>out.txt # a.zip",
            "127.0.0.1;c'a't /etc/passwd",
            "$(whoami)",
        ] {
            assert!(inspect_rce("query.q", atk).is_some(), "Missed RCE: {atk}");
        }

        // Packed telemetry noise like Akamai sensor_data must NEVER FP!
        let telemetry = r#"|nc>oLjPc).#ka0vw7yOwc7W$rAvM6lYO)^1wClrp*IH|e3>M{jD$!S~-9g)z_WFIG7"#;
        assert!(
            inspect_rce("json.sensor_data", telemetry).is_none(),
            "Unexpected RCE FP on telemetry blob"
        );
    }
}
