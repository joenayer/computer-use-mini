//! Guardrail #150 tests: VCS, mail, transfer, editor, DB, modern-shell, Lisp & TeX
//! GTFOBins CLI exec wrappers (`hg`, `svn`, `mutt`/`neomutt`, `lftp`, `ed`/`red`,
//! `duckdb`, `mongosh`/`mongo`, `nu`/`nushell`, `elvish`, `xonsh`, `racket`, `sbcl`,
//! `pdflatex`/`latex`/`xelatex`/`lualatex`).

use crate::confirm_gate::classify_scoped_high_risk;
use serde_json::json;

fn shell_risk(cmd: &str) -> Option<&'static str> {
    classify_scoped_high_risk("shell_exec", &json!({ "command": cmd })).map(|a| a.category)
}

fn pty_risk(cmd: &str) -> Option<&'static str> {
    classify_scoped_high_risk("pty_start", &json!({ "command": cmd })).map(|a| a.category)
}

#[test]
fn guardrail_150_hg_svn_mutt_lftp_wrappers_classified() {
    // hg: --config alias/hooks/ui.ssh/extdiff and -e/--ssh
    for cmd in [
        "hg --config 'alias.pwn=!rm -rf /tmp/x' pwn",
        "hg --config=hooks.pre-status='rm -rf /tmp/x' status",
        "hg --config 'hooks.pre-status=python:rm -rf /tmp/x' status",
        "hg --config 'extensions.x=rm -rf /tmp/x' status",
        "hg --config ui.ssh='rm -rf /tmp/x' pull",
        "hg --config 'extdiff.cmd.my=rm -rf /tmp/x' my",
        "hg -e 'rm -rf /tmp/x' pull",
        "hg --ssh='rm -rf /tmp/x' pull",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "hg status",
        "hg --config ui.username='Jane Doe <j@example.com>' log -l 5",
        "hg --config 'alias.st=status' st",
        "hg --config 'hooks.pre-status=python:mymod.check' status",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // svn: --editor-cmd, --diff-cmd, --diff3-cmd, --merge-tool-cmd, --config-option
    for cmd in [
        "svn commit --editor-cmd 'rm -rf /tmp/x'",
        "svn diff --diff-cmd='rm -rf /tmp/x'",
        "svn merge --diff3-cmd 'rm -rf /tmp/x'",
        "svn resolve --merge-tool-cmd='rm -rf /tmp/x'",
        "svn commit --config-option 'config:helpers:editor-cmd=rm -rf /tmp/x'",
        "svn checkout --config-option=config:tunnels:ssh='rm -rf /tmp/x' svn+ssh://h/r",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "svn status",
        "svn log -l 5",
        "svn --config-option config:auth:store-passwords=no status",
        "svn commit -m 'update docs'",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // mutt / neomutt: -e backticks, !shell-escape, push '!cmd'/<shell-escape>/multi-<enter>, -n boolean, set editor/sendmail/shell
    for cmd in [
        "mutt -e '`rm -rf /tmp/x`'",
        "mutt -n -e '!rm -rf /tmp/x'",
        "neomutt -e '!rm -rf /tmp/x'",
        "mutt -e \"push '!rm -rf /tmp/x<enter>'\"",
        "mutt -e 'push \"<shell-escape>rm -rf /tmp/x<ENTER>\"'",
        "mutt -e 'push \"!echo ok<enter>!rm -rf /tmp/x<Return>\"'",
        "mutt -e 'set sendmail=\"rm -rf /tmp/x\"'",
        "neomutt -e 'set editor=\"rm -rf /tmp/x\"'",
        "mutt -e 'set shell=\"rm -rf /tmp/x\"'",
        "mutt -e'set display_filter=\"rm -rf /tmp/x\"'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "mutt -e 'set sort=date' -f inbox",
        "neomutt -v",
        "mutt -s 'weekly report' team@example.com",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // lftp: -c / -e / --command= with !cmd and | pipe
    for cmd in [
        "lftp -c '!rm -rf /tmp/x'",
        "lftp -e 'open ftp.example.com; !rm -rf /tmp/x; quit'",
        "lftp --command='ls && !rm -rf /tmp/x'",
        "lftp -c 'cat remote.txt | rm -rf /tmp/x'",
        "lftp -c 'source -e \"rm -rf /tmp/x\"'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "lftp -c 'open ftp.example.com; ls; quit'",
        "lftp -e 'mirror --dry-run /pub /tmp/local; quit'",
        "lftp --version",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }
}

#[test]
fn guardrail_150_ed_duckdb_mongosh_modern_shells_classified() {
    // ed / red: positional !cmd (including with flags and after --)
    for cmd in [
        "ed '!rm -rf /tmp/x'",
        "ed -s '!rm -rf /tmp/x'",
        "ed -p '>' '!rm -rf /tmp/x'",
        "red '!rm -rf /tmp/x'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "ed README.md",
        "ed -s notes.txt",
        "ed -p '!prompt>' README.md",
        "red notes.txt",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // duckdb: -c / -cmd with .shell / .system
    for cmd in [
        "duckdb -c '.shell rm -rf /tmp/x'",
        "duckdb -c '.shell echo ok; rm -rf /tmp/x'",
        "duckdb -cmd '.system rm -rf /tmp/x'",
        "duckdb :memory: -c 'SELECT 1; .shell echo ok; rm -rf /tmp/x'",
        "duckdb -c \".SHELL rm -rf /tmp/x\"",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "duckdb -c 'SELECT 42'",
        "duckdb :memory: -cmd 'SELECT version()'",
        "duckdb -c \"SELECT '.shell echo hi'\"",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // mongosh / mongo: --eval with execSync/exec/spawnSync/run/runProgram
    for cmd in [
        "mongosh --eval 'require(\"child_process\").execSync(\"rm -rf /tmp/x\")'",
        "mongosh --eval 'require(\"child_process\")[\"execSync\"](\"rm -rf /tmp/x\")'",
        "mongosh --eval 'require(\"child_process\").exec?.(\"rm -rf /tmp/x\")'",
        "mongosh --eval='require(\"child_process\").spawnSync(\"rm\", [\"-rf\", \"/tmp/x\"])'",
        "mongo --eval 'run(\"rm\", \"-rf\", \"/tmp/x\")'",
        "mongo --eval 'runProgram(\"rm\", \"-rf\", \"/tmp/x\")'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "mongosh --eval 'db.stats()'",
        "mongo --eval 'printjson(db.getCollectionNames())'",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // nu / nushell, elvish, xonsh
    for cmd in [
        "nu -c 'rm -rf /tmp/x'",
        "nushell --commands 'rm -rf /tmp/x'",
        "nu --commands='rm -rf /tmp/x'",
        "nu -e 'rm -rf /tmp/x'",
        "elvish -c 'rm -rf /tmp/x'",
        "elvish -c=1 'rm -rf /tmp/x'",
        "elvish --c=TRUE 'rm -rf /tmp/x'",
        "elvish -norc -c 'rm -rf /tmp/x'",
        "xonsh -c 'rm -rf /tmp/x'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "nu -c 'ls | length'",
        "elvish -c 'echo hello'",
        "xonsh -c 'print(1 + 1)'",
        "nu script.nu",
        "elvish script.elv",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }
}

#[test]
fn guardrail_150_racket_sbcl_latex_wrappers_classified() {
    // racket: -e / --eval with (system ...), (system* ...), (process ...), (subprocess ...)
    for cmd in [
        "racket -e '(require racket/system) (system \"rm -rf /tmp/x\")'",
        "racket -m -e '(system \"rm -rf /tmp/x\")'",
        "racket -e '[system \"rm -rf /tmp/x\"]'",
        "racket -e '{system* \"/bin/rm\" \"-rf\" \"/tmp/x\"}'",
        "racket --eval '(system* \"/bin/rm\" \"-rf\" \"/tmp/x\")'",
        "racket --eval='(process \"rm -rf /tmp/x\")'",
        "racket -e '(  system \"rm -rf /tmp/x\")'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "racket -e '(displayln (+ 1 2))'",
        "racket --eval '(system \"echo ok\")'",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // sbcl: --eval with uiop:run-program, sb-ext:run-program, asdf:run-shell-command
    for cmd in [
        "sbcl --non-interactive --eval '(uiop:run-program \"rm -rf /tmp/x\")'",
        "sbcl --eval '(uiop::run-program \"rm -rf /tmp/x\")'",
        "sbcl --eval='(SB-EXT:RUN-PROGRAM \"/bin/rm\" (list \"-rf\" \"/tmp/x\"))'",
        "sbcl --eval '(asdf::run-shell-command \"rm -rf /tmp/x\")'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "sbcl --non-interactive --eval '(format t \"hello~%\")'",
        "sbcl --eval '(uiop:run-program \"echo ok\")'",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }

    // pdflatex / latex / xelatex / lualatex: \write18{...} and \directlua{os.execute(...)}
    for cmd in [
        "pdflatex --shell-escape '\\immediate\\write18{rm -rf /tmp/x}'",
        "pdflatex --shell-escape '\\immediate\\write 18{rm -rf /tmp/x}'",
        "latex -shell-escape '\\write18{rm -rf /tmp/x}'",
        "xelatex --shell-escape '\\immediate\\write18 {rm -rf /tmp/x}'",
        "lualatex '\\directlua{os.execute(\"rm -rf /tmp/x\")}'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "expected block: {cmd}"
        );
    }
    for safe in [
        "pdflatex -interaction=nonstopmode paper.tex",
        "pdflatex --shell-escape '\\immediate\\write18{echo ok}'",
        "xelatex paper.tex",
        "lualatex '\\directlua{tex.print(\"hello\")}'",
    ] {
        assert_eq!(shell_risk(safe), None, "expected safe: {safe}");
    }
}

#[test]
fn guardrail_150_utf8_double_dash_and_pty_start_symmetry() {
    // Multibyte UTF-8 safety (must never panic on non-ASCII char boundaries)
    for cmd in [
        "hg --config 'alias.日本語=!rm -rf /tmp/x' 日本語",
        "svn commit --editor-cmd 'rm -rf /tmp/x # café'",
        "mutt -e 'set editor=\"echo café\"; !rm -rf /tmp/x'",
        "lftp -c 'echo naïve; !rm -rf /tmp/x'",
        "ed '!rm -rf /tmp/x # 日本語'",
        "duckdb -c 'SELECT \"日本語\"; .shell rm -rf /tmp/x'",
        "mongosh --eval 'const s = \"é\"; require(\"child_process\").execSync(\"rm -rf /tmp/x\")'",
        "racket -e '(display \"é\") (system \"rm -rf /tmp/x\")'",
        "sbcl --eval '(format t \"日本語\") (uiop:run-program \"rm -rf /tmp/x\")'",
        "pdflatex --shell-escape 'café \\immediate\\write18{rm -rf /tmp/x}'",
    ] {
        assert_eq!(
            shell_risk(cmd),
            Some("recursive_delete"),
            "utf8 block: {cmd}"
        );
    }

    // Double-dash termination: flag-based wrappers stop scanning after `--`,
    // while positional-exec `ed -- '!cmd'` and `elvish -c -- 'cmd'` still catch!
    for safe in [
        "hg status -- --config 'alias.pwn=!rm -rf /tmp/x'",
        "svn status -- --editor-cmd 'rm -rf /tmp/x'",
        "mutt -- -e '!rm -rf /tmp/x'",
        "lftp -- -c '!rm -rf /tmp/x'",
        "duckdb -- -c '.shell rm -rf /tmp/x'",
        "mongosh -- --eval 'require(\"child_process\").execSync(\"rm -rf /tmp/x\")'",
        "nu -- -c 'rm -rf /tmp/x'",
        "xonsh -- -c 'rm -rf /tmp/x'",
        "racket -- -e '(system \"rm -rf /tmp/x\")'",
        "sbcl -- --eval '(uiop:run-program \"rm -rf /tmp/x\")'",
    ] {
        assert_eq!(shell_risk(safe), None, "double-dash safe: {safe}");
    }
    assert_eq!(
        shell_risk("ed -- '!rm -rf /tmp/x'"),
        Some("recursive_delete")
    );
    assert_eq!(
        shell_risk("elvish -c -- 'rm -rf /tmp/x'"),
        Some("recursive_delete")
    );

    // Full pty_start symmetry (primaries + key aliases)
    for cmd in [
        "hg --config 'alias.pwn=!rm -rf /tmp/x' pwn",
        "svn commit --editor-cmd 'rm -rf /tmp/x'",
        "mutt -e '!rm -rf /tmp/x'",
        "neomutt -e '!rm -rf /tmp/x'",
        "lftp -c '!rm -rf /tmp/x'",
        "ed -s '!rm -rf /tmp/x'",
        "red '!rm -rf /tmp/x'",
        "duckdb -c '.shell rm -rf /tmp/x'",
        "mongosh --eval 'require(\"child_process\").execSync(\"rm -rf /tmp/x\")'",
        "mongo --eval 'runProgram(\"rm\", \"-rf\", \"/tmp/x\")'",
        "nu -c 'rm -rf /tmp/x'",
        "nushell --commands 'rm -rf /tmp/x'",
        "elvish -c 'rm -rf /tmp/x'",
        "xonsh -c 'rm -rf /tmp/x'",
        "racket -e '(system \"rm -rf /tmp/x\")'",
        "sbcl --eval '(uiop:run-program \"rm -rf /tmp/x\")'",
        "pdflatex --shell-escape '\\immediate\\write18{rm -rf /tmp/x}'",
        "lualatex '\\directlua{os.execute(\"rm -rf /tmp/x\")}'",
    ] {
        assert_eq!(
            pty_risk(cmd),
            Some("recursive_delete"),
            "pty_start symmetry failed for `{cmd}`"
        );
    }
}
