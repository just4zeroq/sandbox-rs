//! Shared sandbox preludes for the local and Ray backends.

use regex::Regex;
use std::sync::LazyLock;

/// Shell prelude injected into `bash -c` commands.
pub const SHELL_PRELUDE: &str = r#"
__sb_run() {
    local cmd="$1"; shift
    local args=()
    for arg in "$@"; do
        if [[ "$arg" == /* ]]; then
            args+=("${SANDBOX_ROOT}${arg}")
        else
            args+=("$arg")
        fi
    done
    command "$cmd" "${args[@]}"
}
for __c in cat ls cp mv head tail wc grep find rm mkdir touch chmod stat file; do
    eval "$__c() { __sb_run $__c \"\$@\"; }"
done
"#;

/// Python preamble injected into `execute_code()` invocations.
pub const PYTHON_PREAMBLE: &str = r#"def _sb_setup():
    import builtins, io, os, pathlib
    root = os.environ.get("SANDBOX_ROOT", "")
    if not root:
        return
    pfx = root + "/"
    def rp(p):
        if isinstance(p, str) and p.startswith("/") and not (
            p.startswith((pfx, "/dev/", "/proc/", "/sys/")) or p == root
        ):
            return root + p
        if hasattr(p, "__fspath__"):
            s = os.fspath(p)
            if isinstance(s, str) and s.startswith("/") and not (
                s.startswith((pfx, "/dev/", "/proc/", "/sys/")) or s == root
            ):
                import pathlib
                return pathlib.Path(root + s)
        return p
    _orig = builtins.open
    def _open(f, *a, **k):
        return _orig(rp(f), *a, **k)
    builtins.open = io.open = _open
    def _path_open(self, mode="r", buffering=-1, encoding=None,
                   errors=None, newline=None):
        return _orig(rp(self), mode, buffering, encoding, errors, newline)
    pathlib.Path.open = _path_open
    for _n in ("stat", "lstat", "listdir", "scandir", "mkdir", "makedirs",
               "remove", "unlink", "rmdir", "open", "chmod"):
        _f = getattr(os, _n, None)
        if _f:
            def _w(_o=_f):
                def _fn(p, *a, **k):
                    return _o(rp(p), *a, **k)
                return _fn
            setattr(os, _n, _w())
    for _n in ("rename", "replace"):
        _f = getattr(os, _n, None)
        if _f:
            def _w2(_o=_f):
                def _fn(src, dst, *a, **k):
                    return _o(rp(src), rp(dst), *a, **k)
                return _fn
            setattr(os, _n, _w2())
_sb_setup()
del _sb_setup
"#;

static REDIRECT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)("(?:[^"\\]|\\.)*"|'[^']*')|(>>?\s*|<\s*)(/[^\s])"#).unwrap()
});

static PYTHON_LANG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"python\d+(\.\d+)*[a-z]*$|python$").unwrap());

/// Rewrite absolute paths in shell redirections (`>`, `>>`, `<`).
/// Quoted strings are left intact.
pub fn rewrite_redirects(command: &str) -> String {
    REDIRECT_RE
        .replace_all(command, |caps: &regex::Captures| {
            if caps.get(1).is_some() {
                return caps.get(0).unwrap().as_str().to_string();
            }
            let operator = caps.get(2).unwrap().as_str();
            if operator.starts_with('<') {
                let start = caps.get(0).unwrap().start();
                if start > 0 && command.as_bytes()[start - 1] == b'<' {
                    return caps.get(0).unwrap().as_str().to_string();
                }
            }
            format!(
                "{}${{SANDBOX_ROOT}}{}",
                operator,
                caps.get(3).unwrap().as_str()
            )
        })
        .into_owned()
}

/// Return true if *language* names a Python interpreter.
pub fn is_python_language(language: &str) -> bool {
    PYTHON_LANG_RE.is_match(language)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_are_rebased() {
        assert_eq!(
            rewrite_redirects("echo hi > /tmp/out"),
            "echo hi > ${SANDBOX_ROOT}/tmp/out"
        );
        assert_eq!(
            rewrite_redirects("echo hi >/tmp/out"),
            "echo hi >${SANDBOX_ROOT}/tmp/out"
        );
        assert_eq!(rewrite_redirects("cat << /tmp/out"), "cat << /tmp/out");
        assert_eq!(
            rewrite_redirects("echo \" > /tmp/x\" > /tmp/y"),
            "echo \" > /tmp/x\" > ${SANDBOX_ROOT}/tmp/y"
        );
        assert_eq!(
            rewrite_redirects("echo '>/tmp/not-a-redirect'"),
            "echo '>/tmp/not-a-redirect'"
        );
    }

    #[test]
    fn python_language_pattern() {
        assert!(is_python_language("python"));
        assert!(is_python_language("python3.13t"));
        assert!(!is_python_language("javascript"));
    }
}
