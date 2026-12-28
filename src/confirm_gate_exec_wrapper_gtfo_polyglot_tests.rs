//! Tests for Guardrail #149 polyglot, scientific, package-manager & interactive GTFOBins wrappers.

use super::classify_scoped_high_risk;
use serde_json::json;

fn assert_blocked(cmds: &[(&str, &str)]) {
    for &(cmd, expected_cat) in cmds {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected high-risk classification for `{cmd}`"));
        assert_eq!(hit.category, expected_cat, "wrong category for `{cmd}`");
    }
}

fn assert_safe(cmds: &[&str]) {
    for &cmd in cmds {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(
            hit.is_none(),
            "expected safe command `{cmd}` not to trigger confirm gate, got {hit:?}"
        );
    }
}

#[test]
fn guardrail_149_apt_rpm_sftp_fzf_wrappers_classified() {
    assert_blocked(&[
        // apt / apt-get
        (
            "apt-get update -o APT::Update::Pre-Invoke::='rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "apt update -o APT::Update::Post-Invoke::='chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "apt-get -o DPkg::Pre-Invoke::='git reset --hard' install foo",
            "git_reset_hard",
        ),
        (
            "apt --option=DPkg::Post-Invoke::='rm -rf /tmp/foo' upgrade",
            "recursive_delete",
        ),
        (
            "apt-get -o DPkg::Pre-Install-Pkgs::='rm -rf /tmp/foo' install foo",
            "recursive_delete",
        ),
        // rpm (incl. quote-aware parens, --define/-D, rpm.execute)
        ("rpm --eval '%(rm -rf /tmp/foo)'", "recursive_delete"),
        (
            r#"rpm --eval '%(echo ")"; rm -rf /tmp/foo)'"#,
            "recursive_delete",
        ),
        (
            "rpm --define 'x %(rm -rf /tmp/foo)' --eval '%{x}'",
            "recursive_delete",
        ),
        (
            "rpm -D 'x %{lua:os.execute(\"chmod -R 777 /tmp/foo\")}' -E '%{x}'",
            "recursive_permission_change",
        ),
        (
            "rpm -E '%{lua:rpm.execute(\"rm\", \"-rf\", \"/tmp/foo\")}'",
            "recursive_delete",
        ),
        (
            "rpm --eval='%{lua:io.popen(\"git reset --hard\")}'",
            "git_reset_hard",
        ),
        // sftp
        ("sftp -S 'rm -rf /tmp/foo' host", "recursive_delete"),
        (
            "sftp -D 'chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "sftp -o ProxyCommand='rm -rf /tmp/foo' host",
            "recursive_delete",
        ),
        (
            "sftp -o KnownHostsCommand='git reset --hard' host",
            "git_reset_hard",
        ),
        // fzf (incl. quote-aware parens, alternate delimiters, change-preview, transform-*)
        ("fzf --preview='rm -rf /tmp/foo'", "recursive_delete"),
        (
            r#"fzf --bind 'enter:execute(echo ")"; rm -rf /tmp/foo)'"#,
            "recursive_delete",
        ),
        (
            "fzf --bind 'enter:execute{chmod -R 777 /tmp/foo}'",
            "recursive_permission_change",
        ),
        (
            "fzf --bind 'enter:execute[rm -rf /tmp/foo]'",
            "recursive_delete",
        ),
        (
            "fzf --bind='start:execute-silent(rm -rf /tmp/foo)'",
            "recursive_delete",
        ),
        (
            "fzf --bind 'ctrl-x:become(git reset --hard)'",
            "git_reset_hard",
        ),
        (
            "fzf --bind 'change:reload(rm -rf /tmp/foo)'",
            "recursive_delete",
        ),
        (
            "fzf --bind 'focus:change-preview(rm -rf /tmp/foo)'",
            "recursive_delete",
        ),
        (
            "fzf --bind 'focus:transform-header(chmod -R 777 /tmp/foo)'",
            "recursive_permission_change",
        ),
    ]);

    assert_safe(&[
        "apt-get update",
        "apt -o Acquire::http::Proxy=http://proxy:8080 update",
        "apt-get -o APT::Update::Pre-Invoke::='echo ok' update",
        "rpm -qa",
        "rpm --eval '%{_bindir}'",
        "rpm --define 'x echo ok' --eval '%{x}'",
        "sftp host",
        "sftp -o StrictHostKeyChecking=no host",
        "fzf --preview 'cat {}'",
        "fzf --bind 'enter:accept'",
    ]);
}

#[test]
fn guardrail_149_r_julia_elixir_erl_wrappers_classified() {
    assert_blocked(&[
        // Rscript / R (incl. pipe)
        (
            r#"Rscript -e 'system("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"R --vanilla -e 'system2("rm", c("-rf", "/tmp/foo"))'"#,
            "recursive_delete",
        ),
        (
            r#"Rscript -e "shell('chmod -R 777 /tmp/foo')""#,
            "recursive_permission_change",
        ),
        (
            r#"Rscript -e 'pipe("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        // julia (incl. Cmd([...]))
        ("julia -e 'run(`rm -rf /tmp/foo`)'", "recursive_delete"),
        (
            "julia --eval='read(`chmod -R 777 /tmp/foo`, String)'",
            "recursive_permission_change",
        ),
        ("julia -E 'open(`git reset --hard`)'", "git_reset_hard"),
        (
            r#"julia -e 'run(Cmd(["sh", "-c", "rm -rf /tmp/foo"]))'"#,
            "recursive_delete",
        ),
        // elixir (incl. System.shell & Port.open)
        (
            r#"elixir -e 'System.cmd("rm", ["-rf", "/tmp/foo"])'"#,
            "recursive_delete",
        ),
        (
            r#"elixir -e 'System.shell("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"elixir -e 'Port.open({:spawn, "chmod -R 777 /tmp/foo"}, [])'"#,
            "recursive_permission_change",
        ),
        (
            r#"elixir -e ':os.cmd(~c"chmod -R 777 /tmp/foo")'"#,
            "recursive_permission_change",
        ),
        (
            r#"elixir -e ":os.cmd('git reset --hard')""#,
            "git_reset_hard",
        ),
        // erl (incl. erlang:open_port)
        (
            r#"erl -noshell -eval 'os:cmd("rm -rf /tmp/foo"), halt().'"#,
            "recursive_delete",
        ),
        (
            r#"erl -eval 'erlang:open_port({spawn, "chmod -R 777 /tmp/foo"}, [])'"#,
            "recursive_permission_change",
        ),
    ]);

    assert_safe(&[
        "Rscript -e 'print(1 + 1)'",
        r#"Rscript -e 'system("echo ok")'"#,
        "julia -e 'println(1 + 1)'",
        "julia -e 'println(\"`rm -rf /tmp/foo`\")'",
        "julia -e \"c = '`'; println(c)\"",
        "elixir -e 'IO.puts(1 + 1)'",
        r#"elixir -e 'System.shell("echo ok")'"#,
        "erl -noshell -eval 'io:format(\"ok~n\"), halt().'",
        r#"erl -eval 'os:cmd("echo ok")'"#,
    ]);
}

#[test]
fn guardrail_149_gnuplot_octave_guile_dc_wrappers_classified() {
    assert_blocked(&[
        // gnuplot (incl. backticks & pipe "< cmd")
        (
            r#"gnuplot -e 'system("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            "gnuplot -e \"system 'chmod -R 777 /tmp/foo'\"",
            "recursive_permission_change",
        ),
        ("gnuplot -e '!git reset --hard'", "git_reset_hard"),
        ("gnuplot -e 'print `rm -rf /tmp/foo`'", "recursive_delete"),
        (
            r#"gnuplot -e 'plot "< rm -rf /tmp/foo"'"#,
            "recursive_delete",
        ),
        // octave / octave-cli (incl. popen)
        (
            r#"octave --eval 'system("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"octave-cli --eval="unix('chmod -R 777 /tmp/foo')""#,
            "recursive_permission_change",
        ),
        (
            r#"octave --eval 'dos("git reset --hard")'"#,
            "git_reset_hard",
        ),
        (
            r#"octave --eval 'popen("rm -rf /tmp/foo", "r")'"#,
            "recursive_delete",
        ),
        // guile (incl. adjacent calls, whitespace after '(', open-input-pipe/open-pipe)
        (
            r#"guile -c '(system "true")(system "rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"guile -c '( system "chmod -R 777 /tmp/foo" )'"#,
            "recursive_permission_change",
        ),
        (
            r#"guile -c '(system* "rm" "-rf" "/tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"guile -c '(open-input-pipe "git reset --hard")'"#,
            "git_reset_hard",
        ),
        // dc (incl. [!cmd]x macro execution)
        ("dc -e '!rm -rf /tmp/foo'", "recursive_delete"),
        ("dc -e '[!rm -rf /tmp/foo]x'", "recursive_delete"),
        (
            "dc --expression='1 1 + p !chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
    ]);

    assert_safe(&[
        "gnuplot -e 'plot sin(x)'",
        r#"gnuplot -e 'system("echo ok")'"#,
        "octave --eval 'disp(1 + 1)'",
        r#"octave --eval 'system("echo ok")'"#,
        "octave-cli script.m",
        "guile -c '(display (+ 1 2))'",
        r#"guile -c '(system "echo ok")'"#,
        "dc -e '1 2 + p'",
        "dc -e '[!echo ok]x'",
        "dc -e '1 2 !=a'",
    ]);
}

#[test]
fn guardrail_149_utf8_double_dash_and_pty_start_symmetry() {
    // Multibyte UTF-8 before dangerous payloads must not panic and must still classify.
    assert_blocked(&[
        (
            r#"Rscript -e 'x <- "🚀ééé"; system("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            "gnuplot -e 'set title \"ééé\"; !rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        ("rpm --eval 'ééé %(rm -rf /tmp/foo)'", "recursive_delete"),
        (
            "julia -e 's = \"🚀ééé\"; run(`rm -rf /tmp/foo`)'",
            "recursive_delete",
        ),
    ]);

    assert_safe(&[
        "apt-get update -- -o APT::Update::Pre-Invoke::='rm -rf /tmp/foo'",
        "rpm -- --eval '%(rm -rf /tmp/foo)'",
        "sftp -- -S 'rm -rf /tmp/foo' host",
        "fzf -- --preview='rm -rf /tmp/foo'",
        "Rscript -- -e 'system(\"rm -rf /tmp/foo\")'",
        "julia -- -e 'run(`rm -rf /tmp/foo`)'",
        "elixir -- -e ':os.cmd(~c\"rm -rf /tmp/foo\")'",
        "erl -- -eval 'os:cmd(\"rm -rf /tmp/foo\")'",
        "gnuplot -- -e '!rm -rf /tmp/foo'",
        "octave -- --eval 'system(\"rm -rf /tmp/foo\")'",
        "guile -- -c '(system \"rm -rf /tmp/foo\")'",
        "dc -- -e '!rm -rf /tmp/foo'",
    ]);

    for (cmd, expected_cat) in [
        (
            "apt-get update -o APT::Update::Pre-Invoke::='rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        ("rpm --eval '%(rm -rf /tmp/foo)'", "recursive_delete"),
        ("sftp -S 'rm -rf /tmp/foo' host", "recursive_delete"),
        ("fzf --preview='rm -rf /tmp/foo'", "recursive_delete"),
        (
            r#"Rscript -e 'system("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        ("julia -e 'run(`rm -rf /tmp/foo`)'", "recursive_delete"),
        (
            r#"elixir -e 'System.shell("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"erl -eval 'os:cmd("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        ("gnuplot -e '!rm -rf /tmp/foo'", "recursive_delete"),
        (
            r#"octave --eval 'system("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"guile -c '(system "rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        ("dc -e '!rm -rf /tmp/foo'", "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("pty_start", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected pty_start classification for `{cmd}`"));
        assert_eq!(
            hit.category, expected_cat,
            "wrong pty_start category for `{cmd}`"
        );
    }
}
