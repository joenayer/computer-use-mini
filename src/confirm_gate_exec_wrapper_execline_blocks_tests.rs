//! Regression tests for skarnet `execline` loop, dispatch, and substitution
//! wrappers (`forx`, `forstdin`, `forbacktickx`, `loopwhilex`, `multidefine`,
//! `multisubstitute`, `export-array`, `runblock`) — Guardrail #136.

use serde_json::json;

use super::classify_scoped_high_risk;

#[test]
fn guardrail_136_execline_loop_and_substitution_wrappers_classified() {
    let destructive_cases = [
        // forx: braced, options with args, el_semicolon, and execlineb -c
        ("forx X { a b } rm -rf /tmp/foo", "recursive_delete"),
        (
            "forx -E -P 4 -o 0,1 -- ITEM { one two } rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "forx -p -x 2 ITEM ' a' ' b' '' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "execlineb -c 'forx X { a b } rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        ("/usr/bin/forx X { a } rm -rf /tmp/foo", "recursive_delete"),
        // forstdin: options with args & --
        ("forstdin LINE rm -rf /tmp/foo", "recursive_delete"),
        (
            "forstdin -E -P 2 -N -C -d : -o 0 -- LINE rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "forstdin -p -0 -x 1 LINE rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // forbacktickx: destructive in backtickcmd block OR remainder, braced & el_semicolon
        (
            "forbacktickx LINE { rm -rf /tmp/foo } echo done",
            "recursive_delete",
        ),
        (
            "forbacktickx -E -P 2 -d : -o 0 -- LINE { echo a } rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "forbacktickx -p -0 LINE ' rm' ' -rf' ' /tmp/foo' '' echo done",
            "recursive_delete",
        ),
        (
            "forbacktickx LINE ' echo' ' hi' '' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // loopwhilex: short & long gol_main options
        ("loopwhilex rm -rf /tmp/foo", "recursive_delete"),
        ("loopwhilex -o 0,1 rm -rf /tmp/foo", "recursive_delete"),
        ("loopwhilex -x2 rm -rf /tmp/foo", "recursive_delete"),
        (
            "loopwhilex --ok-codes=0,1 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "loopwhilex --ok-codes 0,1 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "loopwhilex --exclude-codes=1 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "loopwhilex --exclude-codes 1 -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // multidefine: braced, options, el_semicolon
        (
            "multidefine 'a:b' { A B } rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "multidefine -0 -r -N -C -d : -- 'a:b' { A B } rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "multidefine -d: 'a:b' ' A' ' B' '' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // multisubstitute: braced & el_semicolon
        (
            "multisubstitute { importas A A define B b } rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "multisubstitute ' importas' ' A' ' A' '' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // export-array: braced, empty value-list allowed, -d, el_semicolon
        (
            "export-array ARR { a b } rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "export-array -d : -- ARR { a b } rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("export-array ARR { } rm -rf /tmp/foo", "recursive_delete"),
        (
            "export-array -d: ARR ' a' ' b' '' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // runblock: numeric n, -P, -n argshift, -r allowing n=0
        ("runblock 1 rm -rf /tmp/foo", "recursive_delete"),
        ("runblock -P -n 2 1 rm -rf /tmp/foo", "recursive_delete"),
        ("runblock -r 0 rm -rf /tmp/foo", "recursive_delete"),
        ("runblock -n2 -- 1 rm -rf /tmp/foo", "recursive_delete"),
    ];

    for (cmd, expected) in destructive_cases {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert_eq!(
            got.as_ref().map(|h| h.category),
            Some(expected),
            "expected `{expected}` for `{cmd}`, got {got:?}"
        );
    }

    let benign_cases = [
        // Benign commands
        "forx X { a b } echo ok",
        "forstdin LINE echo ok",
        "forbacktickx LINE { echo a } echo ok",
        "loopwhilex --ok-codes=0 echo ok",
        "multidefine 'a b' { A B } echo ok",
        "multisubstitute { importas A A } echo ok",
        "export-array -d : ARR { a b } echo ok",
        "runblock 1 echo ok",
        // Data-only blocks must NOT trigger false positives
        "forx X { rm -rf /tmp/foo } echo safe",
        "multidefine 'a b' { rm -rf /tmp/foo } echo safe",
        "export-array ARR { rm -rf /tmp/foo } echo safe",
        // Invalid / unterminated / empty-block no-ops matching upstream C
        "forx X { } rm -rf /tmp/foo",
        "forx X { a b",
        "forstdin LINE",
        "forbacktickx '' { rm -rf /tmp/foo } echo done",
        "forbacktickx LINE { } rm -rf /tmp/foo",
        "multidefine 'a b' { } rm -rf /tmp/foo",
        "multisubstitute { importas A A",
        "export-array 'BAD=VAR' { a } rm -rf /tmp/foo",
        "runblock 0 rm -rf /tmp/foo",
        "runblock notanumber rm -rf /tmp/foo",
    ];

    for cmd in benign_cases {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(got.is_none(), "expected None for `{cmd}`, got {got:?}");
    }
}
