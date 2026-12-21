"""Rebuild the embedded IDNA list from a reviewed local PSL snapshot."""
from pathlib import Path

root = Path(__file__).resolve().parent
rules = set()
for line in (root / "vendor/public_suffix_list.dat").read_text(encoding="utf8").splitlines():
    line = line.strip()
    if line and not line.startswith("//"):
        rules.add(line.encode("idna").decode().lower())
assert {"co.uk", "github.io", "*.ck", "!www.ck"} <= rules
(root / "src/suffixes.inc").write_text(
    "// Generated from vendor/public_suffix_list.dat (MPL-2.0), ASCII IDNA\n"
    + "".join('"'+x+'",\n' for x in sorted(rules)),encoding="ascii")
