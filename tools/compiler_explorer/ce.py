#!/usr/bin/env python3
"""The "Try it" links of the algorithms pages: each example of tests/algorithm_examples/<id>.cpp opened in Compiler
Explorer (godbolt.org) - edited, compiled and run there.

An example becomes a Compiler Explorer tree of two files:
  example.cpp    the page's code: the example's section and the "includes" section of the test file, the dataforge
                 includes replaced by dataforge.hpp, and show(<the value its EXPECT_EQ checks>) printing the result
                 (Compiler Explorer compiles a tree's file of this name: the name is not ours to choose)
  dataforge.hpp  the dataforge headers the example includes, in one file (each "..." include inlined once, the
                 system's <...> kept), and show()
Compiler Explorer can't take dataforge's tree of headers: #include <https://...> isn't resolved, and the state in the
link itself would be too long (the header is ~50 KB). So the state is stored by Compiler Explorer's short-link service
(godbolt.org/z/..., kept forever), and docs/algorithms/compiler-explorer.json maps each example to its link with a hash
of its example.cpp: the MkDocs hook (hook.py) puts the link where a page writes [...](ce:<id>/<example>), and fails
the build when the example's code changed since its link was made. A change of the headers alone keeps the links:
each holds the headers of its day, and they still compile.

  ce.py --check            every example has a fresh link (no network)
  ce.py --update           makes the missing and stale links: each example is compiled and run by Compiler
                           Explorer first (its output must be the EXPECT_EQ's value), then stored; writes the map
  ce.py --show <id>/<ex>   prints the example.cpp (and with --header the dataforge.hpp)

Compiler Explorer's libraries: zlib, ICU, OpenSSL, Boost are there (LIBRARIES: a header -> the library's id and
version); bzip2, lz4, lzma, zstd are not - an example needing them can't have a link.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
EXAMPLES = os.path.join("tests", "algorithm_examples")
MAP = os.path.join("docs", "algorithms", "compiler-explorer.json")
API = "https://godbolt.org/api"
USER_AGENT = "dataforge-docs (https://github.com/apotocki/dataforge)"

# the compiler the links open with (Compiler Explorer keeps its old compilers: a link stays as made)
COMPILER = "g162"   # x86-64 gcc 16.2
OPTIONS = "-std=c++20 -O2"
# the key files' headers (all key types, 1 MB) take longer than Compiler Explorer's 20 seconds with -O2
HEAVY = "dataforge/pubkey/"
HEAVY_OPTIONS = "-std=c++20 -O0"
# a dataforge header -> the Compiler Explorer libraries it needs ({"id": ..., "version": ...})
LIBRARIES = {"dataforge/unicode/icu.hpp": [{"id": "icu", "version": "782"}],
             "dataforge/compression/deflate.hpp": [{"id": "zlib", "version": "131"}]}

MARK_RE = re.compile(r"^\s*//\s*--8<--\s*\[(start|end):([\w-]+)\]\s*$")
# an include may end with a comment: #include "../utility/data_ops.hpp" // reverse_bytes
DF_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"(dataforge/[^"]+)"\s*(?://.*)?$')
INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"\s*(?://.*)?$')
ONCE_RE = re.compile(r"^\s*#\s*pragma\s+once\s*$")
TEST_RE = re.compile(r"^TEST\(")


class Error(Exception):
    pass


# ---------------------------------------------------------------- the test file

def dedent(lines):
    width = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
    return [x[width:] if x.strip() else "" for x in lines]


def split_args(s):
    """the top-level comma-separated arguments of a call's text"""
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    out.append(cur.strip())
    return out


def parse(path):
    """the sections of a test file (name -> lines) and each section's EXPECT_EQ after its end marker (name ->
    [(value, expected)])"""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    sections, checks, open_name, after = {}, {}, None, None
    for line in lines:
        m = MARK_RE.match(line)
        if m:
            kind, name = m.groups()
            if kind == "start":
                if open_name:
                    raise Error(f"{path}: section '{name}' starts inside '{open_name}'")
                open_name, sections[name] = name, []
            else:
                if name != open_name:
                    raise Error(f"{path}: the end of '{name}' isn't the open section's ('{open_name}')")
                open_name, after = None, name
                checks[name] = []
            continue
        if open_name:
            sections[open_name].append(line)
        elif after:
            if line.startswith("}") or TEST_RE.match(line):
                after = None
                continue
            e = re.match(r"^\s*EXPECT_EQ\((.*)\);\s*$", line)
            if e:
                args = split_args(e.group(1))
                if len(args) == 2:
                    checks[after].append(tuple(args))
    if open_name:
        raise Error(f"{path}: section '{open_name}' isn't closed")
    return {k: dedent(v) for k, v in sections.items()}, checks


# ---------------------------------------------------------------- the two files

SHOW = """
// ---- show(): prints an example's result - an integer in hex, a text, the bytes of a range in hex
#include <cstdio>
#include <string_view>
#include <type_traits>

template <typename T>
void show(T const& v)
{
    if constexpr (std::is_integral_v<T>) {
        std::printf("0x%0*llX\\n", int(sizeof(T) * 2), (unsigned long long)(std::make_unsigned_t<T>)v);
    } else if constexpr (std::is_convertible_v<T const&, std::string_view>) {
        std::string_view s = v;
        std::printf("\\"%.*s\\"\\n", int(s.size()), s.data());
    } else {
        for (auto b : v) std::printf("%02X ", unsigned((unsigned char)b));
        std::printf("\\n");
    }
}
"""


def amalgamate(headers, root=ROOT):
    """the dataforge headers (include/<name>) in one text, each "..." include inlined once"""
    inc = os.path.join(root, "include")
    seen, out = set(), []

    def resolve(name, here):
        for base in (here, inc):
            p = os.path.normpath(os.path.join(base, name))
            if os.path.isfile(p):
                return p
        raise Error(f"no header '{name}' (included from {here})")

    def add(path):
        if path in seen:
            return
        seen.add(path)
        out.append(f"// ---- {os.path.relpath(path, inc).replace(os.sep, '/')}\n")
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                if ONCE_RE.match(line):
                    continue
                m = INCLUDE_RE.match(line)
                if m:
                    add(resolve(m.group(1), os.path.dirname(path)))
                    continue
                out.append(line if line.endswith("\n") else line + "\n")

    for h in headers:
        add(resolve(h, inc))
    return ("#pragma once\n// The dataforge headers of an example in one file (dataforge's "
            "tools/compiler_explorer/ce.py): https://github.com/apotocki/dataforge\n\n" + "".join(out) + SHOW)


class Example:
    """an example of tests/algorithm_examples/<alg>.cpp as Compiler Explorer's files"""
    def __init__(self, alg, name, root=ROOT):
        path = os.path.join(root, EXAMPLES, f"{alg}.cpp")
        if not os.path.isfile(path):
            raise Error(f"no {EXAMPLES}/{alg}.cpp")
        sections, checks = parse(path)
        if "includes" not in sections:
            raise Error(f"{path}: no section 'includes'")
        if name not in sections or name == "includes":
            raise Error(f"{path}: no example section '{name}'")
        if not checks.get(name):
            raise Error(f"{path}: no EXPECT_EQ(<value>, <expected>) after the section '{name}' (what show() prints)")
        self.key = f"{alg}/{name}"
        self.headers = [m.group(1) for m in map(DF_INCLUDE_RE.match, sections["includes"]) if m]
        includes = []
        for x in sections["includes"]:   # without the dataforge ones, and the blank lines they leave
            if not DF_INCLUDE_RE.match(x) and (x.strip() or (includes and includes[-1].strip())):
                includes.append(x)
        self.checks = checks[name]
        body = [("    " + x) if x else "" for x in sections[name]]
        shows = [f"    show({v});   // prints {re.sub(r'(?<=[0-9a-fA-F])[uUlL]+$', '', e)}" for v, e in self.checks]
        self.source = ("#include \"dataforge.hpp\"   // the dataforge headers of this example in one file, and show()\n"
                       + "\n".join(includes) + "\n\nint main()\n{\n" + "\n".join(body) + "\n\n"
                       + "\n".join(shows) + "\n}\n")
        self.root = root
        self.options = HEAVY_OPTIONS if any(h.startswith(HEAVY) for h in self.headers) else OPTIONS
        self.libs = [lib for h in self.headers for lib in LIBRARIES.get(h, [])]

    def code_hash(self):
        """what the link shows of the page: the example's code and the compiler"""
        return hashlib.sha256(f"{COMPILER}\n{self.options}\n{self.source}".encode("utf-8")).hexdigest()[:16]

    def header(self):
        return amalgamate(self.headers, self.root)

    def compiler(self, execute):
        filters = {"binary": False, "binaryObject": False, "commentOnly": True, "demangle": True,
                   "directives": True, "execute": execute, "intel": True, "labels": True, "libraryCode": False,
                   "trim": False, "debugCalls": False}
        return {"id": COMPILER, "options": self.options, "filters": filters, "libs": self.libs, "specialoutputs": [],
                "tools": [], "overrides": []}

    def state(self):
        """Compiler Explorer's ClientState: the tree of the two files, open, run by an executor"""
        header = self.header()
        files = [("example.cpp", self.source), ("dataforge.hpp", header)]
        return {
            "sessions": [{"id": i, "language": "c++", "source": text, "filename": name, "compilers": [],
                          "executors": []} for i, (name, text) in enumerate(files, 1)],
            "trees": [{
                "id": 1, "cmakeArgs": "", "customOutputFilename": "", "isCMakeProject": False,
                "compilerLanguageId": "c++",
                "files": [{"fileId": i, "isIncluded": True, "isOpen": True, "isMainSource": i == 1,
                           "filename": name, "content": text, "editorId": i, "langId": "c++"}
                          for i, (name, text) in enumerate(files, 1)],
                "newFileId": len(files) + 1, "compilers": [],
                "executors": [{"compilerVisible": False, "compilerOutputVisible": True, "arguments": "",
                               "argumentsVisible": False, "stdin": "", "stdinVisible": False,
                               "compiler": self.compiler(True), "runtimeTools": [], "overrides": []}],
            }],
        }

    def expected_output(self):
        """what show() prints for the EXPECT_EQs of an integer (("int", value)) or a text literal (("text", the quoted
        text: a hash in hex, "ba78..."sv); None: an expectation of another kind, not compared"""
        lines = []
        for _, e in self.checks:
            m = re.fullmatch(r"(0[xX][0-9a-fA-F]+|\d+)[uUlL]*", e.strip())
            t = re.fullmatch(r'("[^"\\]*")(?:sv|s)?', e.strip())
            if m:
                lines.append(("int", int(m.group(1), 0)))
            elif t:
                lines.append(("text", t.group(1)))
            else:
                return None
        return lines


# ---------------------------------------------------------------- Compiler Explorer

def post(path, payload):
    req = urllib.request.Request(f"{API}/{path}", data=json.dumps(payload).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(r.read().decode("utf-8"))


def run(ex):
    """compiles and runs the example on Compiler Explorer: its stdout lines; Error when it doesn't build or run"""
    r = post(f"compiler/{COMPILER}/compile", {
        "source": ex.source, "files": [{"filename": "dataforge.hpp", "contents": ex.header()}],
        "options": {"userArguments": ex.options, "compilerOptions": {"executorRequest": True},
                    "filters": {"execute": True}, "tools": [], "libraries": ex.libs},
        "lang": "c++", "allowStoreCodeDebug": False})
    build = r.get("buildResult", {})
    if build.get("code", 0) != 0 or r.get("code") != 0:
        err = "\n".join(x.get("text", "") for x in build.get("stderr", []) + r.get("stderr", []))
        raise Error(f"{ex.key}: Compiler Explorer: build {build.get('code')}, run {r.get('code')}\n{err}")
    return [x.get("text", "") for x in r.get("stdout", [])]


def shorten(ex):
    return post("shortener", ex.state())["url"]


# ---------------------------------------------------------------- the map

def load_map(root=ROOT):
    path = os.path.join(root, MAP)
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_map(links, root=ROOT):
    with open(os.path.join(root, MAP), "w", encoding="utf-8", newline="\n") as f:
        json.dump(dict(sorted(links.items())), f, indent=2)
        f.write("\n")


def page_examples(root=ROOT):
    """the examples the pages link to: <id>/<example> of every [...](ce:<id>/<example>) in docs/algorithms/*.md"""
    folder = os.path.join(root, "docs", "algorithms")
    keys = []
    for f in sorted(os.listdir(folder)):
        if f.endswith(".md"):
            with open(os.path.join(folder, f), encoding="utf-8") as fh:
                keys += CE_LINK_RE.findall(fh.read())
    return list(dict.fromkeys(keys))


CE_LINK_RE = re.compile(r"\]\(ce:([\w-]+/[\w-]+)\)")


def link_of(key, links, root=ROOT):
    """the url of an example's link; Error when it has none or its code changed since"""
    alg, name = key.split("/", 1)
    ex = Example(alg, name, root)
    entry = links.get(key)
    if not entry:
        raise Error(f"{key}: no Compiler Explorer link (tools/compiler_explorer/ce.py --update)")
    if entry.get("code") != ex.code_hash():
        raise Error(f"{key}: the example changed since its Compiler Explorer link was made "
                    "(tools/compiler_explorer/ce.py --update)")
    return entry["url"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="every example a page links to has a fresh link")
    ap.add_argument("--update", action="store_true", help="make the missing and stale links (network)")
    ap.add_argument("--show", metavar="ID/EXAMPLE", help="print the example.cpp of an example")
    ap.add_argument("--header", action="store_true", help="with --show: print the dataforge.hpp too")
    args = ap.parse_args()
    if not (args.check or args.update or args.show):
        ap.error("--check, --update or --show is required")
    try:
        if args.show:
            ex = Example(*args.show.split("/", 1))
            print(ex.source)
            if args.header:
                print(ex.header())
            return 0
        links, errors = load_map(), 0
        for key in page_examples():
            try:
                link_of(key, links)
                print(f"ok      {key}  {links[key]['url']}")
            except Error as e:
                if not args.update:
                    print(f"error: {e}", file=sys.stderr)
                    errors += 1
                    continue
                ex = Example(*key.split("/", 1))
                out = run(ex)
                want = ex.expected_output()
                if want is not None:
                    got = [("int", int(x, 16)) if re.fullmatch(r"0x[0-9A-F]+", x) else ("text", x)
                           for x in out if re.fullmatch(r'0x[0-9A-F]+|"[^"]*"', x)]
                    if got != want:
                        raise Error(f"{key}: Compiler Explorer printed {out}, the test expects {ex.checks}")
                links[key] = {"code": ex.code_hash(), "url": shorten(ex)}
                save_map(links)
                print(f"made    {key}  {links[key]['url']}  (ran: {' | '.join(out)})")
        return 1 if errors else 0
    except (Error, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
