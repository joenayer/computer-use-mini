# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.4.x` | Yes (active maintenance) |
| `0.3.x` | Security fixes only |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Please report security issues privately using GitHub's Private Vulnerability Reporting on `joenayer/computer-use-mini` rather than opening a public issue. Include reproduction steps, affected version (`mini-mcpd --version`), and impact.

## Security Model

`mini-mcpd` is designed to run on a loopback interface (`127.0.0.1`) behind an authenticated TLS reverse proxy or tunnel:

- **Constant-Time Secret Path**: Optional high-entropy URL path verified via `subtle::ConstantTimeEq`, never written to logs.
- **Zero `unsafe` Rust**: Enforced at compile time with `[lints.rust] unsafe_code = "forbid"`.
- **Protected Path Guard**: Lexically normalizes paths and iteratively resolves symlinks (including dangling symlinks, up to 40 hops) before destructive writes, moves, edits, or deletes.
- **Protected Infrastructure Guard**: Blocks destructive `rm`, `find -delete`, disk/firewall ops, `docker stop/rm/down`, `systemctl stop/disable/mask`, and wrapper/interpreter/pipe evasions unless `confirm_destructive=true` is explicitly supplied.
- **SSRF Defense**: `fs_read(url)` and `browser_inspect(fast_fetch)` restrict schemes to `http`/`https`, resolve DNS, and reject loopback, private, link-local, CGNAT, and multicast IPs on both the initial request and every redirect hop.
- **Audited Privileged Ops**: `sudo`, `confirm_destructive=true`, PTY input, and desktop `kill_app`/`run_script` actions are logged to a rotating JSONL audit log (`logs/audit.jsonl`).
