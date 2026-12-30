"""String-, template-, and regex-literal-aware JavaScript comment stripper.

Used by Guardrails #153 and #154 so JS source checks never match commented-out
code and never corrupt URL literals ("https://..."), line-continuation strings,
or regex literals (/https:\\/\\//, /[/*]/, /'/).
"""

REGEX_PREFIX_KEYWORDS = frozenset(
    {
        "return",
        "throw",
        "case",
        "in",
        "of",
        "typeof",
        "void",
        "delete",
        "new",
        "yield",
        "await",
        "else",
        "do",
    }
)
REGEX_PREFIX_CHARS = set("=(,:!?;{[,&|^~+-*%<>")


def _can_start_regex(last_tok: str) -> bool:
    if not last_tok:
        return True
    if last_tok in REGEX_PREFIX_KEYWORDS:
        return True
    return len(last_tok) == 1 and last_tok in REGEX_PREFIX_CHARS


def strip_js_comments(src: str) -> str:
    out: list[str] = []
    n = len(src)
    i = 0
    last_tok = ""
    # Stack of brace depths for active `${ ... }` interpolations inside template literals.
    tpl_brace_stack: list[int] = []

    def scan_template(pos: int) -> int:
        nonlocal last_tok
        out.append("`")
        pos += 1
        while pos < n:
            ch = src[pos]
            if ch == "\\" and pos + 1 < n:
                out.append(src[pos : pos + 2])
                pos += 2
                continue
            if ch == "`":
                out.append("`")
                last_tok = "`"
                return pos + 1
            if ch == "$" and pos + 1 < n and src[pos + 1] == "{":
                out.append("${")
                tpl_brace_stack.append(1)
                last_tok = "{"
                return pos + 2
            out.append(ch)
            pos += 1
        last_tok = "`"
        return pos

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        # Line comment
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue

        # Block comment (replace with space to avoid fusing adjacent tokens)
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            out.append(" ")
            continue

        # Single- or double-quoted string literal (handles escaped newlines `\\\n`)
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    out.append(src[i : i + 2])
                    i += 2
                    continue
                out.append(c)
                i += 1
                if c == quote:
                    break
            last_tok = quote
            continue

        # Template literal
        if ch == "`":
            i = scan_template(i)
            continue

        # Closing brace of a `${ ... }` template interpolation resumes template scanning
        if ch == "}" and tpl_brace_stack:
            tpl_brace_stack[-1] -= 1
            if tpl_brace_stack[-1] == 0:
                tpl_brace_stack.pop()
                out.append("}")
                # Resume template body without re-emitting a backtick
                i += 1
                while i < n:
                    tc = src[i]
                    if tc == "\\" and i + 1 < n:
                        out.append(src[i : i + 2])
                        i += 2
                        continue
                    if tc == "`":
                        out.append("`")
                        last_tok = "`"
                        i += 1
                        break
                    if tc == "$" and i + 1 < n and src[i + 1] == "{":
                        out.append("${")
                        tpl_brace_stack.append(1)
                        last_tok = "{"
                        i += 2
                        break
                    out.append(tc)
                    i += 1
                continue
            out.append("}")
            last_tok = "}"
            i += 1
            continue

        if ch == "{" and tpl_brace_stack:
            tpl_brace_stack[-1] += 1
            out.append("{")
            last_tok = "{"
            i += 1
            continue

        # Regex literal (when `/` cannot be division)
        if ch == "/" and _can_start_regex(last_tok):
            out.append("/")
            i += 1
            in_class = False
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    out.append(src[i : i + 2])
                    i += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    out.append("/")
                    i += 1
                    while i < n and src[i].isalpha():
                        out.append(src[i])
                        i += 1
                    break
                out.append(c)
                i += 1
            last_tok = "regex"
            continue

        # Identifier or keyword token tracking
        if ch.isalpha() or ch in ("_", "$"):
            start = i
            while i < n and (src[i].isalnum() or src[i] in ("_", "$")):
                i += 1
            tok = src[start:i]
            out.append(tok)
            last_tok = tok
            continue

        # Numeric literal token tracking
        if ch.isdigit():
            start = i
            while i < n and (src[i].isalnum() or src[i] in (".", "_")):
                i += 1
            tok = src[start:i]
            out.append(tok)
            last_tok = "num"
            continue

        out.append(ch)
        if not ch.isspace():
            last_tok = ch
        i += 1

    return "".join(out)
