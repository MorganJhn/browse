//! Small OS primitives shared across crates: process liveness, executable PATH lookup, Unix uid,
//! and the agent-desk tenant a process's environment names.

use std::path::PathBuf;

#[cfg(unix)]
pub fn uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// Whether process `pid` is still running.
pub fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        // SAFETY: signal 0 only probes whether the process exists.
        let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
        result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        if pid == 0 {
            return false;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(handle, &mut code) != 0;
            CloseHandle(handle);
            ok && code == STILL_ACTIVE as u32
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

/// Finds an executable named `name` on `PATH` (trying `.exe` / `.cmd` on Windows).
pub fn on_path(name: &str) -> Option<PathBuf> {
    first_on_path(&[name])
}

/// A process's environment, from `/proc/<pid>/environ` (Linux; empty elsewhere or when unreadable).
/// Same-user processes only, which is all the relay ever asks about: its own user's MCP servers and CLIs.
pub fn process_env(pid: u32) -> std::collections::HashMap<String, String> {
    let mut env = std::collections::HashMap::new();
    #[cfg(target_os = "linux")]
    if let Ok(bytes) = std::fs::read(format!("/proc/{pid}/environ")) {
        for entry in bytes.split(|b| *b == 0) {
            if let Some(eq) = entry.iter().position(|b| *b == b'=') {
                env.insert(
                    String::from_utf8_lossy(&entry[..eq]).into_owned(),
                    String::from_utf8_lossy(&entry[eq + 1..]).into_owned(),
                );
            }
        }
    }
    env
}

/// The agent-desk tenant an environment names, mirroring agent-desk's own derivation: an explicit
/// `AGENT_DESK_TENANT` (`shared`, `-` and empty-session values mean the shared desk, hence no tenant),
/// else `s-<first 13 chars of PI_SESSION_ID or AGENT_DESK_SESSION, sanitized>`.
pub fn tenant_name_from_env(get: impl Fn(&str) -> Option<String>) -> Option<String> {
    if let Some(t) = get("AGENT_DESK_TENANT") {
        let t = t.trim();
        if !t.is_empty() && t != "shared" && t != "-" {
            return Some(t.to_owned());
        }
        if !t.is_empty() {
            return None; // explicit shared
        }
    }
    let raw = get("PI_SESSION_ID").or_else(|| get("AGENT_DESK_SESSION"))?;
    let sid: String = raw.chars().filter(|c| *c != '\n').take(13).collect();
    let sanitized: String = sid
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if sanitized.is_empty() {
        None
    } else {
        Some(format!("s-{sanitized}"))
    }
}

/// The agent-desk tenant process `pid` belongs to (see [tenant_name_from_env]); `None` for the shared
/// desk, a process with no tenant either way, or one whose environment can't be read. The caller's own
/// pid is never scoped: the relay only scopes other processes' calls (its MCP servers and CLIs), and
/// in-process callers (tests, embeds) keep the unscoped behaviour.
pub fn process_tenant(pid: u32) -> Option<String> {
    if pid == std::process::id() {
        return None;
    }
    let env = process_env(pid);
    tenant_name_from_env(|key| env.get(key).cloned())
}

/// Finds the first matching executable from `names` on `PATH`.
pub fn first_on_path(names: &[&str]) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ""] } else { &[""] };
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for name in names {
            for ext in exts {
                let candidate = dir.join(format!("{name}{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::tenant_name_from_env;
    use std::collections::HashMap;

    fn tenant(env: &[(&str, &str)]) -> Option<String> {
        let map: HashMap<String, String> = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        tenant_name_from_env(|key| map.get(key).cloned())
    }

    #[test]
    fn explicit_tenant_wins() {
        assert_eq!(tenant(&[("AGENT_DESK_TENANT", "probe1"), ("PI_SESSION_ID", "01a25e34-35d6-7314-bc58")]).as_deref(), Some("probe1"));
    }

    #[test]
    fn explicit_shared_means_no_tenant() {
        assert_eq!(tenant(&[("AGENT_DESK_TENANT", "shared"), ("PI_SESSION_ID", "01a25e34-35d6")]), None);
        assert_eq!(tenant(&[("AGENT_DESK_TENANT", "-")]), None);
    }

    #[test]
    fn session_id_derives_s_tenant() {
        assert_eq!(tenant(&[("PI_SESSION_ID", "01a25e34-35d6-7314-bc58-a7c9")]).as_deref(), Some("s-01a25e34-35d6"));
        assert_eq!(tenant(&[("AGENT_DESK_SESSION", "abc/def:1")]).as_deref(), Some("s-abc-def-1"));
        assert_eq!(tenant(&[]), None);
    }
}
