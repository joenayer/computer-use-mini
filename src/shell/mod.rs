mod exec;
mod pty;
mod pty_manage;
mod pty_ring;
mod validate;

#[cfg(test)]
mod tests;

const SENSITIVE_ENV_VARS: &[&str] = &[
    "MINI_MCP_SECRET_PATH",
    "OAUTH_UPSTREAM",
    "MINI_MCP_EXT_TOKEN",
    "MINI_MCP_GITHUB_TOKEN",
];

pub(crate) use exec::contains_sudo_word;
pub use exec::shell_exec;
pub use pty::PtyManager;
