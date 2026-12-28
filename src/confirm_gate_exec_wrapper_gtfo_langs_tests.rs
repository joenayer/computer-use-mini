//! Guardrail #151 tests: Polyglot language runtime & extended shell/mail/multicall
//! GTFOBins CLI exec wrappers (`ghci`, `swipl`, `groovy`, `gforth`, `clisp`, `csi`,
//! `rake`, `csh`/`tcsh`, `ksh93`/`mksh`/`oksh`/`pdksh`, `rc`, `yash`/`osh`/`ysh`/`ion`,
//! `toybox`, `mail`/`mailx`/`s-nail`).

use crate::confirm_gate::classify_scoped_high_risk;
use serde_json::json;

fn shell_risk(cmd: &str) -> Option<&'static str> {
    classify_scoped_high_risk("shell_exec", &json!({ "command": cmd })).map(|a| a.category)
}

fn pty_risk(cmd: &str) -> Option<&'static str> {
    classify_scoped_high_risk("pty_start", &json!({ "command": cmd })).map(|a| a.category)
}

#[test]
fn guardrail_151_ghci_swipl_groovy_gforth_wrappers_classified() {
    // ghci: -e with :! cmd, callCommand, callProcess, readProcess, system, rawSystem, shell
    for cmd in [
        "ghci -e ':! rm -rf /tmp/x'",
        "ghci -e ':!rm -rf /tmp/x'",
        "/usr/bin/ghci -e 'System.Process.callCommand \"rm -rf /tmp/x\"'",
        "ghci -e 'callCommand (\"rm -rf /tmp/x\")'",
        "ghci -e 'callCommand\"rm -rf /tmp/x\"'",
        "ghci -e 'readCreateProcess (shell \"rm -rf /tmp/x\") \"\"'",
        "ghci -e 'callProcess \"rm\" [\"-rf\", \"/tmp/x\"]'",
        "ghci -e 'readProcess \"rm\" [\"-rf\", \"/tmp/x\"] \"\"'",
        "ghci -e 'system \"rm -rf /tmp/x\"'",
        "ghci -v0 -e 'rawSystem \"rm\" [\"-rf\", \"/tmp/x\"]'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "ghci -e '1 + 2'",
        "ghci -eventlog -e 'putStrLn \"hello\"'",
        "ghci --version",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // swipl: -g / --goal= / -t with shell('...') / process_create(...)
    for cmd in [
        "swipl -g \"shell('rm -rf /tmp/x')\" -t halt",
        "swipl --goal=\"shell(\\\"rm -rf /tmp/x\\\")\" -t halt",
        "swipl -q -g \"process_create(path('rm'), ['-rf', '/tmp/x'], [])\" -t halt",
        "swipl -t \"shell('rm -rf /tmp/x')\"",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "swipl -g \"writeln(hello)\" -t halt",
        "swipl -g \"shell('echo ok')\" -t halt",
        "swipl --version",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // groovy: -e with execute(), optional-paren execute, triple-quoted, -l/-i, Runtime.exec, ProcessBuilder
    for cmd in [
        "groovy -e '\"rm -rf /tmp/x\".execute().text'",
        "groovy -e \"'rm -rf /tmp/x'.execute()\"",
        "groovy -e '\"rm -rf /tmp/x\".execute null, null'",
        "groovy -e '\"\"\"rm -rf /tmp/x\"\"\".execute()'",
        "groovy -e \"'''rm -rf /tmp/x'''.execute()\"",
        "groovy -l -e '\"rm -rf /tmp/x\".execute()'",
        "groovy -i -e '\"rm -rf /tmp/x\".execute()'",
        "groovy -e '[\"rm\", \"-rf\", \"/tmp/x\"].execute()'",
        "groovy -e '[\"rm\", \"-rf\", \"/tmp/x\"].execute null, null'",
        "groovy -e 'Runtime.getRuntime().exec(\"rm -rf /tmp/x\")'",
        "groovy -e 'new ProcessBuilder(\"rm\", \"-rf\", \"/tmp/x\").start()'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "groovy -e 'println 1 + 1'",
        "groovy -e '\"echo ok\".execute()'",
        "groovy --version",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // gforth: -e with s" cmd" system / s\" cmd" system
    for cmd in [
        "gforth -e 's\" rm -rf /tmp/x\" system bye'",
        "gforth -e 'S\\\" rm -rf /tmp/x\" SYSTEM bye'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "gforth -e '1 2 + . bye'",
        "gforth -e 's\" echo ok\" system bye'",
        "gforth --version",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }
}

#[test]
fn guardrail_151_clisp_csi_rake_wrappers_classified() {
    // clisp: -x with (ext:shell "..."), -c -x, (ext::run-shell-command "..."), (ext:run-program ...), (shell "...")
    for cmd in [
        "clisp -x '(ext:shell \"rm -rf /tmp/x\")'",
        "clisp -c -x '(ext:shell \"rm -rf /tmp/x\")'",
        "clisp -q -x '(EXT::RUN-SHELL-COMMAND \"rm -rf /tmp/x\")'",
        "clisp -x '(ext:run-program \"/bin/rm\" :arguments (list \"-rf\" \"/tmp/x\"))'",
        "clisp -x '(shell \"rm -rf /tmp/x\")'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "clisp -x '(+ 1 2)'",
        "clisp -x '(ext:shell \"echo ok\")'",
        "clisp --version",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // csi (Chicken Scheme): -e / -p / -P / -eval / -print / -pretty-print with system/system*/process-spawn
    for cmd in [
        "csi -e '(import (chicken process)) (system \"rm -rf /tmp/x\")'",
        "csi -p '(system* \"rm -rf /tmp/x\")'",
        "csi -P '(system \"rm -rf /tmp/x\")'",
        "csi -pretty-print '(process-spawn \"/bin/rm\" (list \"-rf\" \"/tmp/x\"))'",
        "csi -eval '(process-run \"/bin/rm\" (list \"-rf\" \"/tmp/x\"))'",
        "csi -print '(process-execute \"/bin/rm\" (list \"-rf\" \"/tmp/x\"))'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "csi -e '(print (+ 1 2))'",
        "csi -p '(system \"echo ok\")'",
        "csi -version",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // rake: -e / -j -e / --execute* with paren & paren-less Ruby exec forms
    for cmd in [
        "rake -e 'system(\"rm -rf /tmp/x\")'",
        "rake -e 'system \"rm -rf /tmp/x\"'",
        "rake -e 'IO.popen \"rm -rf /tmp/x\"'",
        "rake -j -e 'system \"rm\", \"-rf\", \"/tmp/x\"'",
        "rake --execute='exec(\"rm\", \"-rf\", \"/tmp/x\")'",
        "rake --execute-print 'spawn(\"rm -rf /tmp/x\")'",
        "rake --execute-continue '`rm -rf /tmp/x`'",
        "rake -E '%x{rm -rf /tmp/x}'",
        "rake -e 'IO.popen(\"rm -rf /tmp/x\")'",
        "rake -e 'Open3.capture3(\"rm\", \"-rf\", \"/tmp/x\")'",
        "rake -e 'puts \"#{`rm -rf /tmp/x`}\"'",
        "rake -e 'puts \"#{system(\"rm -rf /tmp/x\")}\"'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "rake -e 'puts 1 + 2'",
        "rake -e 'puts \"system(\\\"rm -rf /tmp/x\\\")\"'",
        "rake -T",
        "rake --version",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }
}

#[test]
fn guardrail_151_ext_shells_toybox_mail_wrappers_classified() {
    // csh / tcsh, ksh93 / mksh / oksh / pdksh, rc, yash / osh / ysh / ion
    for cmd in [
        "csh -c 'rm -rf /tmp/x'",
        "csh -fc 'rm -rf /tmp/x'",
        "/bin/tcsh -c 'rm -rf /tmp/x'",
        "tcsh -f -c 'rm -rf /tmp/x'",
        "ksh93 -c 'rm -rf /tmp/x'",
        "ksh93 -oexec -c 'rm -rf /tmp/x'",
        "ksh93 -euo pipefail -c 'rm -rf /tmp/x'",
        "ksh93 -eonoclobber -c 'rm -rf /tmp/x'",
        "mksh -ec 'rm -rf /tmp/x'",
        "mksh -onoclobber -c 'rm -rf /tmp/x'",
        "oksh -o errexit -c 'rm -rf /tmp/x'",
        "pdksh -c 'rm -rf /tmp/x'",
        "rc -c 'rm -rf /tmp/x'",
        "rc -ec 'rm -rf /tmp/x'",
        "yash -oexec --command 'rm -rf /tmp/x'",
        "yash -eo errexit -c 'rm -rf /tmp/x'",
        "yash -c 'rm -rf /tmp/x'",
        "osh -c 'rm -rf /tmp/x'",
        "ysh --command 'rm -rf /tmp/x'",
        "ion -c 'rm -rf /tmp/x'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "csh -c 'echo hello'",
        "tcsh -f script.csh",
        "ksh93 -c 'echo ok'",
        "mksh -c 'ls -la'",
        "oksh -c 'echo ok'",
        "pdksh -c 'echo ok'",
        "rc -c 'echo ok'",
        "yash script.sh",
        "osh -c 'echo hi'",
        "ysh -c 'echo hi'",
        "ion -c 'echo hi'",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // toybox multi-call binary (direct dangerous subcommand + nested shell)
    for cmd in [
        "toybox rm -rf /tmp/x",
        "toybox sh -c 'rm -rf /tmp/x'",
        "toybox -- rm -rf /tmp/x",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in ["toybox ls -la", "toybox --help", "toybox echo hello"] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // mail / mailx / s-nail: -S sendmail=/mta=/editor=/VISUAL=/PAGER=/pipe-* + -F/-f before -S
    for cmd in [
        "mail -S 'sendmail=rm -rf /tmp/x' user@example.com",
        "mail -F -S 'sendmail=rm -rf /tmp/x' user@example.com",
        "mail -f -S 'sendmail=rm -rf /tmp/x'",
        "mailx -S 'mta=rm -rf /tmp/x' user@example.com",
        "s-nail -S 'editor=rm -rf /tmp/x' -s hi user@example.com",
        "s-nail -Svisual='rm -rf /tmp/x' user@example.com",
        "s-nail -S 'pipe-text/plain=rm -rf /tmp/x' -f inbox",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "mail -s 'status update' team@example.com",
        "mail -S editor=vim user@example.com",
        "mailx -S sendmail=/usr/sbin/sendmail -s hi user@example.com",
        "s-nail -V",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }
}

#[test]
fn guardrail_151_utf8_double_dash_and_pty_start_symmetry() {
    // Multibyte UTF-8 safety
    for cmd in [
        "ghci -e 'putStrLn \"日本語\" >> system \"rm -rf /tmp/x\"'",
        "swipl -g \"writeln('café'), shell('rm -rf /tmp/x')\" -t halt",
        "groovy -e 'println \"日本語\"; \"rm -rf /tmp/x\".execute()'",
        "gforth -e '.\" café\" s\" rm -rf /tmp/x\" system bye'",
        "clisp -x '(format t \"日本語\") (ext:shell \"rm -rf /tmp/x\")'",
        "csi -e '(print \"é\") (system \"rm -rf /tmp/x\")'",
        "rake -e 'puts \"café\"; system(\"rm -rf /tmp/x\")'",
        "tcsh -c 'echo 日本語; rm -rf /tmp/x'",
        "mksh -c 'echo café; rm -rf /tmp/x'",
        "s-nail -S 'sendmail=rm -rf /tmp/x # 日本語' user@example.com",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "utf8 block: {cmd}"
        );
    }

    // Double-dash termination for all 21 flag-based binaries
    for safe in [
        "ghci -- -e ':! rm -rf /tmp/x'",
        "swipl -- -g \"shell('rm -rf /tmp/x')\"",
        "groovy -- -e '\"rm -rf /tmp/x\".execute()'",
        "gforth -- -e 's\" rm -rf /tmp/x\" system bye'",
        "clisp -- -x '(ext:shell \"rm -rf /tmp/x\")'",
        "csi -- -e '(system \"rm -rf /tmp/x\")'",
        "rake -- -e 'system(\"rm -rf /tmp/x\")'",
        "csh -- -c 'rm -rf /tmp/x'",
        "tcsh -- -c 'rm -rf /tmp/x'",
        "ksh93 -- -c 'rm -rf /tmp/x'",
        "mksh -- -c 'rm -rf /tmp/x'",
        "oksh -- -c 'rm -rf /tmp/x'",
        "pdksh -- -c 'rm -rf /tmp/x'",
        "rc -- -c 'rm -rf /tmp/x'",
        "yash -- -c 'rm -rf /tmp/x'",
        "osh -- -c 'rm -rf /tmp/x'",
        "ysh -- -c 'rm -rf /tmp/x'",
        "ion -- -c 'rm -rf /tmp/x'",
        "mail -- -S 'sendmail=rm -rf /tmp/x'",
        "mailx -- -S 'mta=rm -rf /tmp/x'",
        "s-nail -- -S 'sendmail=rm -rf /tmp/x'",
    ] {
        assert_eq!(shell_risk(safe), None, "double-dash safe: {safe}");
    }

    // Full pty_start symmetry (block + safe-negative) across all 22 binaries
    for (danger, safe) in [
        ("ghci -e ':! rm -rf /tmp/x'", "ghci -e '1 + 2'"),
        (
            "swipl -g \"shell('rm -rf /tmp/x')\" -t halt",
            "swipl --version",
        ),
        (
            "groovy -e '\"rm -rf /tmp/x\".execute()'",
            "groovy --version",
        ),
        (
            "gforth -e 's\" rm -rf /tmp/x\" system bye'",
            "gforth --version",
        ),
        (
            "clisp -x '(ext:shell \"rm -rf /tmp/x\")'",
            "clisp --version",
        ),
        ("csi -e '(system \"rm -rf /tmp/x\")'", "csi -version"),
        ("rake -e 'system(\"rm -rf /tmp/x\")'", "rake --version"),
        ("csh -c 'rm -rf /tmp/x'", "csh -c 'echo ok'"),
        ("tcsh -c 'rm -rf /tmp/x'", "tcsh -c 'echo ok'"),
        ("ksh93 -c 'rm -rf /tmp/x'", "ksh93 -c 'echo ok'"),
        ("mksh -c 'rm -rf /tmp/x'", "mksh -c 'echo ok'"),
        ("oksh -c 'rm -rf /tmp/x'", "oksh -c 'echo ok'"),
        ("pdksh -c 'rm -rf /tmp/x'", "pdksh -c 'echo ok'"),
        ("rc -c 'rm -rf /tmp/x'", "rc -c 'echo ok'"),
        ("yash -c 'rm -rf /tmp/x'", "yash -c 'echo ok'"),
        ("osh -c 'rm -rf /tmp/x'", "osh -c 'echo ok'"),
        ("ysh --command 'rm -rf /tmp/x'", "ysh --command 'echo ok'"),
        ("ion -c 'rm -rf /tmp/x'", "ion -c 'echo ok'"),
        ("toybox -- rm -rf /tmp/x", "toybox ls -la"),
        (
            "mail -S 'sendmail=rm -rf /tmp/x' user@example.com",
            "mail -S editor=vim user@example.com",
        ),
        (
            "mailx -S 'mta=rm -rf /tmp/x' user@example.com",
            "mailx -S smtp=smtp.example.com user@example.com",
        ),
        (
            "s-nail -S 'mta=rm -rf /tmp/x' user@example.com",
            "s-nail -V",
        ),
    ] {
        assert_eq!(
            pty_risk(danger),
            Some("recursive_delete"),
            "pty_start block failed for `{danger}`"
        );
        assert_eq!(pty_risk(safe), None, "pty_start safe failed for `{safe}`");
    }
}
