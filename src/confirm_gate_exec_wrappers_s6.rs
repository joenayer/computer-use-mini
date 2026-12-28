//! skarnet `s6` and `s6-networking` exec-wrapper payload extractors split out
//! from `confirm_gate_exec_wrappers_proc.rs` to keep every Confirm Gate module
//! well below its LOC ceiling.

use super::exec_wrappers_ext::scan_posix_wrapper_payloads;
use super::wrappers::quote_shell_argv;

pub(super) fn extract_s6_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "s6-applyuidgid" => extract_s6_applyuidgid_payloads(args, payloads),
        "s6-softlimit" => extract_s6_softlimit_payloads(args, payloads),
        "s6-setlock" => extract_s6_setlock_payloads(args, payloads),
        "s6-setuidgid" => extract_s6_setuidgid_payloads(args, payloads),
        "s6-envdir" => extract_s6_envdir_payloads(args, payloads),
        "s6-envuidgid" => extract_s6_envuidgid_payloads(args, payloads),
        "s6-fghack" => extract_s6_fghack_payloads(args, payloads),
        "s6-ipcclient" => extract_s6_ipcclient_payloads(args, payloads),
        "s6-sudod" => extract_s6_sudod_payloads(args, payloads),
        "s6-notifyoncheck" => extract_s6_notifyoncheck_payloads(args, payloads),
        "s6-ipcserverd" => extract_s6_ipcserverd_payloads(args, payloads),
        "s6-ipcserver-socketbinder" => extract_s6_ipcserver_socketbinder_payloads(args, payloads),
        "s6-ipcserver-access" => extract_s6_ipcserver_access_payloads(args, payloads),
        "s6-ipcserver" => extract_s6_ipcserver_payloads(args, payloads),
        "s6-svlisten1" => extract_s6_svlisten1_payloads(args, payloads),
        "s6-ftrig-listen1" => extract_s6_ftrig_listen1_payloads(args, payloads),
        "s6-tcpserver" => extract_s6_tcpserver_payloads(args, payloads),
        "s6-tcpclient" => extract_s6_tcpclient_payloads(args, payloads),
        "s6-tcpserver-socketbinder" => extract_s6_tcpserver_socketbinder_payloads(args, payloads),
        "s6-tcpserverd" => extract_s6_tcpserverd_payloads(args, payloads),
        "s6-tcpserver-access" => extract_s6_tcpserver_access_payloads(args, payloads),
        "s6-tlsclient" => extract_s6_tlsclient_payloads(args, payloads),
        "s6-tlsserver" => extract_s6_tlsserver_payloads(args, payloads),
        "s6-tlsc" => extract_s6_tlsc_payloads(args, payloads),
        "s6-tlsd" => extract_s6_tlsd_payloads(args, payloads),
        "s6-ucspitlsc" => extract_s6_ucspitlsc_payloads(args, payloads),
        "s6-ucspitlsd" => extract_s6_ucspitlsd_payloads(args, payloads),
        "s6-setsid" => extract_s6_setsid_payloads(args, payloads),
        "s6-env" => extract_s6_env_payloads(args, payloads),
        "s6-nice" => extract_s6_nice_payloads(args, payloads),
        "s6-chroot" => extract_s6_chroot_payloads(args, payloads),
        "s6-maximumtime" => extract_s6_maximumtime_payloads(args, payloads),
        "s6-permafailon" => extract_s6_permafailon_payloads(args, payloads),
        "s6-sudo" => extract_s6_sudo_payloads(args, payloads),
        "s6-pivotchroot" => extract_s6_pivotchroot_payloads(args, payloads),
        "s6-connlimit" => extract_s6_connlimit_payloads(args, payloads),
        "s6-background-watch" => extract_s6_background_watch_payloads(args, payloads),
        "s6-notify-fd-from-socket" => extract_s6_notify_fd_from_socket_payloads(args, payloads),
        "s6-notify-socket-from-fd" => extract_s6_notify_socket_from_fd_payloads(args, payloads),
        "s6-svlisten" => extract_s6_svlisten_payloads(args, payloads),
        "s6-ftrig-listen" => extract_s6_ftrig_listen_payloads(args, payloads),
        _ => {}
    }
}

fn extract_s6_applyuidgid_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-applyuidgid(8): `s6-applyuidgid [-z] [-u uid] [-g gid] [-G gidlist] [-U] prog...`
    scan_posix_wrapper_payloads(args, &[], "ugG", "", None, None, payloads);
}

fn extract_s6_softlimit_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-softlimit(8): `s6-softlimit [-H|-h] [-a|-c|-d|-f|-l|-m|-o|-P|-p|-r|-s|-t val] prog...`
    // Note: `-H` and `-h` set hard limits (NOT help/NonExec).
    scan_posix_wrapper_payloads(args, &[], "acdflmoPprst", "", None, None, payloads);
}

fn extract_s6_setlock_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-setlock(8): `s6-setlock [-n|-N] [-t timeout] [-d fd] [-r|-w] file prog...`
    // `-t` and `-d` take an option argument; first positional is `file`, rest is `prog...`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if matches!(ch, 't' | 'd') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_setuidgid_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-setuidgid(8): `s6-setuidgid account prog...`
    // Takes no options; `args[0]` is `account` (may be empty string `""`), `args[1..]` is `prog...`.
    if args.len() >= 2 {
        payloads.push(quote_shell_argv(&args[1..]));
    }
}

fn extract_s6_envdir_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-envdir(8): `s6-envdir [-I|-i] [-n] [-f] [-L] [-c nullis] dir prog...`
    // Only `-c` takes an option argument; first positional is `dir`, rest is `prog...`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'c' {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_envuidgid_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-envuidgid(8): `s6-envuidgid [-u|-g|-B] [-n] [-i|-D uid:gid:gidlist] account prog...`
    // Only `-D` takes an option argument; first positional is `account`, rest is `prog...`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'D' {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_fghack_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-fghack(8): `s6-fghack prog...`
    // Takes no options; `args[0..]` is `prog...`.
    if !args.is_empty() {
        payloads.push(quote_shell_argv(args));
    }
}

fn extract_s6_ipcclient_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcclient(8): `s6-ipcclient [-q|-Q|-v] [-p localpath] [-l localname] path prog...`
    // `-p` and `-l` take an option argument; first positional is `path`, rest is `prog...`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if matches!(ch, 'p' | 'l') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_sudod_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-sudod(8): `s6-sudod [-0] [-1] [-2] [-d] [-t timeout] [sargv...]`
    // Only `-t` takes an option argument; remaining tokens are `sargv...`.
    scan_posix_wrapper_payloads(args, &[], "t", "", None, None, payloads);
}

fn extract_s6_notifyoncheck_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-notifyoncheck(8):
    // `s6-notifyoncheck [-d] [-3 notiffd] [-s ms] [-T ms] [-t ms] [-w ms] [-n n] [-c checkprog] prog...`
    // `-c` passes an execlineb command string to run as the readiness probe; classify both `-c` and `prog...`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if ch == 'c' {
                let rest = &arg[1 + byte_idx + ch.len_utf8()..];
                if !rest.is_empty() {
                    payloads.push(rest.to_string());
                } else {
                    if let Some(next) = args.get(i + 1) {
                        payloads.push(next.clone());
                    }
                    takes_next = true;
                }
                break;
            }
            if matches!(ch, '3' | 's' | 'T' | 't' | 'w' | 'n') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_s6_ipcserverd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcserverd(8): `s6-ipcserverd [-1] [-v verbosity] [-P|-p] [-c maxconn] [-C localmaxconn] prog...`
    // `-v`, `-c`, and `-C` take an option argument; remaining tokens are `prog...`.
    scan_posix_wrapper_payloads(args, &[], "vcC", "", None, None, payloads);
}

fn extract_s6_ipcserver_socketbinder_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcserver-socketbinder(8):
    // `s6-ipcserver-socketbinder [-d|-D] [-b backlog] [-M|-m] [-a perms] [-B] path prog...`
    // `-b` and `-a` take an option argument; first positional is `path`, rest is `prog...`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if matches!(ch, 'b' | 'a') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_ipcserver_access_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcserver-access(8):
    // `s6-ipcserver-access [-v verbosity] [-E|-e] [-l localname] [-i rulesdir | -x rulesfile] prog...`
    // `-v`, `-l`, `-i`, and `-x` take an option argument; remaining tokens are `prog...`.
    scan_posix_wrapper_payloads(args, &[], "vlix", "", None, None, payloads);
}

fn scan_s6_positional_wrapper_payloads(
    args: &[String],
    arg_opts: &str,
    skip_positionals: usize,
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if arg_opts.contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i.saturating_add(skip_positionals) < args.len() {
        payloads.push(quote_shell_argv(&args[i + skip_positionals..]));
    }
}

fn extract_s6_ipcserver_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcserver(8):
    // `s6-ipcserver [-1] [-q|-Q|-v] [-d|-D] [-P|-p] [-a perms] [-c maxconn] [-C localmaxconn] [-b backlog] [-G gidlist] [-g gid] [-u uid] [-U] path prog...`
    scan_s6_positional_wrapper_payloads(args, "acCbGgu", 1, payloads);
}

fn extract_s6_svlisten1_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-svlisten1(8): `s6-svlisten1 [-U|-u|-D|-d|-r|-R] [-t timeout] servicedir prog...`
    scan_s6_positional_wrapper_payloads(args, "t", 1, payloads);
}

fn extract_s6_ftrig_listen1_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ftrig-listen1(8): `s6-ftrig-listen1 [-t timeout] fifodir regexp prog...`
    scan_s6_positional_wrapper_payloads(args, "t", 2, payloads);
}

fn extract_s6_tcpserver_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpserver(8):
    // `s6-tcpserver [-q|-Q|-v] [-1] [-c maxconn] [-C localmaxconn] [-b backlog] [-G gidlist] [-g gid] [-u uid] [-U] ip port prog...`
    scan_s6_positional_wrapper_payloads(args, "cCbGgu", 2, payloads);
}

fn extract_s6_tcpclient_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpclient(8):
    // `s6-tcpclient [-q|-Q|-v] [-4|-6] [-d|-D] [-r|-R] [-h|-H] [-n|-N] [-t timeout] [-i localip] [-p localport] [-l localname] [-T timeoutconn] host port prog...`
    scan_s6_positional_wrapper_payloads(args, "tiplT", 2, payloads);
}

fn extract_s6_tcpserver_socketbinder_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpserver-socketbinder(8): `s6-tcpserver-socketbinder [-d|-D] [-b backlog] [-M|-m] [-B] ip port prog...`
    scan_s6_positional_wrapper_payloads(args, "b", 2, payloads);
}

fn extract_s6_tcpserverd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpserverd(8): `s6-tcpserverd [-1] [-v verbosity] [-c maxconn] [-C localmaxconn] prog...`
    scan_s6_positional_wrapper_payloads(args, "vcC", 0, payloads);
}

fn extract_s6_tcpserver_access_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpserver-access(8):
    // `s6-tcpserver-access [-v verbosity] [-W|-w] [-D|-d] [-H] [-h] [-R|-r] [-P|-p] [-A|-a] [-l localname] [-B banner] [-t timeout] [-i rulesdir | -x rulesfile] prog...`
    scan_s6_positional_wrapper_payloads(args, "vlBtix", 0, payloads);
}

fn extract_s6_tlsclient_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tlsclient(8): `s6-tlsclient [options] [--] host port prog...`
    // Options taking an argument: s6-tcpclient (`-t`, `-i`, `-p`, `-l`, `-T`) + s6-tlsc (`-k`, `-K`).
    scan_s6_positional_wrapper_payloads(args, "tiplTkK", 2, payloads);
}

fn extract_s6_tlsserver_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tlsserver(8): `s6-tlsserver [options] [--] ip port prog...`
    // Options taking an argument: s6-tcpserver (`-c`, `-C`, `-b`) + s6-tcpserver-access
    // (`-l`, `-B`, `-t`, `-i`, `-x`) + s6-tlsd (`-K`, `-k`) + s6-applyuidgid (`-u`, `-g`, `-G`).
    scan_s6_positional_wrapper_payloads(args, "cCblBtixKkugG", 2, payloads);
}

fn extract_s6_tlsc_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tlsc(8):
    // `s6-tlsc [-S|-s] [-J|-j] [-Y|-y] [-Z|-z] [-v verbosity] [-K kimeout] [-k servername] [-6 rfd] [-7 wfd] [--] prog...`
    scan_s6_positional_wrapper_payloads(args, "vKk67", 0, payloads);
}

fn extract_s6_tlsd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tlsd(8):
    // `s6-tlsd [-S|-s] [-J|-j] [-Y|-y] [-Z|-z] [-v verbosity] [-K kimeout] [-k snilevel] [--] prog...`
    scan_s6_positional_wrapper_payloads(args, "vKk", 0, payloads);
}

fn extract_s6_ucspitlsc_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ucspitlsc(8):
    // `s6-ucspitlsc [-S|-s] [-J|-j] [-Y|-y] [-Z|-z] [-v verbosity] [-K timeout] [-k servername] [-6 fdr] [-7 fdw] [--] prog...`
    scan_s6_positional_wrapper_payloads(args, "vKk67", 0, payloads);
}

fn extract_s6_ucspitlsd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ucspitlsd(8):
    // `s6-ucspitlsd [-S|-s] [-J|-j] [-Y|-y] [-Z|-z] [-v verbosity] [-K timeout] [-k snilevel] [--] prog...`
    scan_s6_positional_wrapper_payloads(args, "vKk", 0, payloads);
}

fn extract_s6_setsid_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-setsid(8):
    // `s6-setsid [-s|-b|-f|-g] [-i|-I|-q] [-d ctty] [--] prog...`
    scan_s6_positional_wrapper_payloads(args, "d", 0, payloads);
}

fn extract_s6_env_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-env(1): `s6-env [-i] [name=value...] prog...`
    // Only boolean `-i` is accepted; after options (or `--`), skip `name=value`
    // assignments (any token containing `=`), then classify `prog...`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        i += 1;
    }
    while i < args.len() && args[i].contains('=') {
        i += 1;
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_s6_nice_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-nice(1): `s6-nice [-I|-i] [-n value] prog...`
    scan_s6_positional_wrapper_payloads(args, "n", 0, payloads);
}

fn extract_s6_chroot_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-chroot(8): `s6-chroot dir prog...`
    // Takes no options; `args[0]` is `dir` and `args[1..]` is `prog...`.
    if args.len() > 1 {
        payloads.push(quote_shell_argv(&args[1..]));
    }
}

fn extract_s6_maximumtime_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-maximumtime(1):
    // `s6-maximumtime [-0|-a|-b|-i|-k|-q|-t|-x|-1|-2] milliseconds prog...`
    scan_s6_positional_wrapper_payloads(args, "", 1, payloads);
}

fn extract_s6_permafailon_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-permafailon(8): `s6-permafailon seconds deathcount statuslist prog...`
    // Takes no options; `args[0..3]` are positional parameters and `args[3..]` is `prog...`.
    if args.len() > 3 {
        payloads.push(quote_shell_argv(&args[3..]));
    }
}

fn extract_s6_sudo_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-sudo(8):
    // `s6-sudo [-q|-Q|-v] [-p bindpath] [-l localname] [-e] [-t timeout] [-T timeoutrun] path [args...]`
    scan_s6_positional_wrapper_payloads(args, "pltT", 1, payloads);
}

fn extract_s6_pivotchroot_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-pivotchroot(8):
    // `s6-pivotchroot old-place-for-new-root new-place-for-old-root prog...`
    // Takes no options; `args[0..2]` are positional paths and `args[2..]` is `prog...`.
    if args.len() > 2 {
        payloads.push(quote_shell_argv(&args[2..]));
    }
}

fn extract_s6_connlimit_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-connlimit(8): `s6-connlimit prog...`
    // Takes no options; `args[0..]` is `prog...`.
    if !args.is_empty() {
        payloads.push(quote_shell_argv(args));
    }
}

fn extract_s6_background_watch_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-background-watch(8):
    // `s6-background-watch [-t|--timeout-ready ms] [-d|--notification-fd fd] pidfile prog...`
    // Uses skalibs `gol_main` with short `-t`/`-d` and long `--timeout-ready`/`--notification-fd`
    // value options, followed by 1 positional `pidfile` and `prog...`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            if matches!(long, "timeout-ready" | "notification-fd") {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if matches!(ch, 't' | 'd') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i.saturating_add(1) < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn scan_s6_gol_wrapper_index(
    args: &[String],
    short_arg_opts: &str,
    long_arg_opts: &[&str],
) -> usize {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            // `--opt=val` is self-contained (1 token); detached `--opt val` consumes 2.
            if long_arg_opts.contains(&long) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if short_arg_opts.contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    i
}

fn extract_s6_el_block_payloads(args: &[String], start: usize, payloads: &mut Vec<String>) {
    if start >= args.len() {
        return;
    }
    if let Some(rel_sep) = args[start..].iter().position(|a| a.is_empty()) {
        let cmd_start = start.saturating_add(rel_sep).saturating_add(1);
        if cmd_start < args.len() {
            payloads.push(quote_shell_argv(&args[cmd_start..]));
        }
    }
}

fn extract_s6_notify_fd_from_socket_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-notify-fd-from-socket(8):
    // `s6-notify-fd-from-socket [-f|--no-doublefork|--doublefork] [-3|--notification-fd fd] [-t|--timeout ms] prog...`
    let i = scan_s6_gol_wrapper_index(args, "3t", &["notification-fd", "timeout"]);
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_s6_notify_socket_from_fd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-notify-socket-from-fd(8):
    // `s6-notify-socket-from-fd [-d|--notification-fd fd] [-f|--no-doublefork|--doublefork] [-t|--timeout ms] [-k|--keep-environment] prog...`
    let i = scan_s6_gol_wrapper_index(args, "dt", &["notification-fd", "timeout"]);
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_s6_svlisten_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-svlisten(8):
    // `s6-svlisten [-U|-u|-d|-D|-r|-R] [-a|-o] [-t timeout] servicedir... "" prog...`
    let i = scan_s6_gol_wrapper_index(args, "t", &[]);
    extract_s6_el_block_payloads(args, i, payloads);
}

fn extract_s6_ftrig_listen_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ftrig-listen(8):
    // `s6-ftrig-listen [-a|--and|-o|--or] [-t|--timeout ms] fifodir1 regexp1 ... "" prog...`
    let i = scan_s6_gol_wrapper_index(args, "t", &["timeout"]);
    extract_s6_el_block_payloads(args, i, payloads);
}
