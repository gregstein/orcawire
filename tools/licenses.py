"""Writes the licence texts of everything inside the two programs to one file.
usage: python tools/licenses.py <out.txt>   (run from the project folder; needs no network)"""
import collections, json, pathlib, subprocess, sys

meta = json.loads(subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1", "--filter-platform", "x86_64-pc-windows-msvc"], capture_output=True, check=True).stdout)
packs = {p["id"]: p for p in meta["packages"]}
deps = {n["id"]: [d["pkg"] for d in n["deps"] if any(k["kind"] is None for k in d["dep_kinds"])] for n in meta["resolve"]["nodes"]}
seen, todo = set(), [i for i in meta["workspace_members"]]
while todo:
    i = todo.pop()
    if i not in seen:
        seen.add(i); todo += deps[i]
texts, none = collections.defaultdict(list), []
for p in sorted((packs[i] for i in seen if i not in meta["workspace_members"]), key=lambda p: p["name"]):
    name = f'{p["name"]} {p["version"]} ({p["license"] or "see text"})'
    here = pathlib.Path(p["manifest_path"]).parent
    files = [f for f in sorted(here.iterdir()) if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE"))]
    for f in files:
        texts["\n".join(l.rstrip() for l in f.read_text("utf-8", "replace").strip().splitlines())].append(name)
    if not files:
        none.append(f'{name} {p["repository"] or ""} {", ".join(p["authors"])}')
rule = "\n\n" + "=" * 78 + "\n"
own = [("Flags: flag-icons 7.10.0", "docs/licenses/flag-icons.txt"), ("Icons: Phosphor Icons 2.1.1", "docs/licenses/phosphor.txt"), ("Font: IBM Plex Sans", "crates/app/assets/fonts/OFL.txt")]
out = ["Licences of the open-source work inside OrcaWire", "\nIP addresses to countries: DB-IP (https://db-ip.com), CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), converted to a smaller format."]
out += [f"{rule}{t}\n\n{pathlib.Path(f).read_text('utf-8').strip()}" for t, f in own]
out += [f"{rule}{chr(10).join(sorted(set(n)))}\n\n{t}" for t, n in texts.items()]
if none:
    out.append(rule + "These libraries name their licence but include no text of it:\n\n" + "\n".join(none))
pathlib.Path(sys.argv[1]).write_text("\n".join(out), "utf-8")
print(len(seen), "packages,", len(texts), "texts,", len(none), "without a text")
