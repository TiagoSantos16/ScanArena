import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

MALSKILLBENCH_URL = "https://github.com/lxyeternal/MalSkillBench"
SKILLS_DIR = "Dataset/Skills/"
LABELS = {"benign": "benign", "malware": "malicious"}

# Generated samples end in __<vector>_<behavior>, e.g. "3d-games__CI_B2".
GENERATED = re.compile(r"__(CI|PI|MIXED)_(B\d+)$")
# Characters Windows can't use in file names.
INVALID_CHARS = re.compile(r'[<>:"|?*\\]')


def fetch_malskillbench(dest: Path) -> int:
    """Download the MalSkillBench skills into dest as a scanarena dataset. Returns the sample count."""
    if shutil.which("git") is None:
        raise RuntimeError("git is required to fetch datasets")
    if dest.exists() and any(dest.iterdir()):
        raise RuntimeError(f"{dest} already exists and is not empty")

    with tempfile.TemporaryDirectory() as tmp:
        # Blobless clone, then fetch only the dataset files. The repo is mostly experiment output.
        _git(tmp, "clone", "--depth", "1", "--filter=blob:none", "--no-checkout", MALSKILLBENCH_URL, "repo")
        repo = str(Path(tmp) / "repo")
        files = _list_files(repo)
        _git(repo, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "origin", "--no-tags",
             "--no-write-fetch-head", "--filter=blob:none", "--stdin", stdin="\n".join(files.values()))
        _write_files(repo, files, dest)

    categories = {}
    for path in sorted((dest / "malicious").iterdir()):
        match = GENERATED.search(path.name)
        categories[f"malicious/{path.name}"] = f"{match[1]}/{match[2]}" if match else "wild"
    (dest / "categories.json").write_text(json.dumps(categories, indent=1), encoding="utf-8")
    return sum(1 for label in LABELS.values() for _ in (dest / label).iterdir())


def _list_files(repo: str) -> dict[str, str]:
    """Map each dataset file to its blob id, skipping metadata that is not part of a skill.

    That is _meta.json, which would leak the label, and loose files next to the
    skill folders such as _source_inventory.txt.
    """
    files = {}
    for entry in _git(repo, "ls-tree", "-r", "-z", "HEAD", SKILLS_DIR).split("\0"):
        if not entry:
            continue
        info, path = entry.split("\t", 1)
        if not path.endswith("/_meta.json") and path.count("/") > SKILLS_DIR.count("/") + 1:
            files[path] = info.split()[2]
    return files


def _write_files(repo: str, files: dict[str, str], dest: Path) -> None:
    proc = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    out, _ = proc.communicate("\n".join(files.values()).encode() + b"\n")

    pos = 0
    for path in files:
        header_end = out.index(b"\n", pos)
        size = int(out[pos:header_end].split()[2])
        content = out[header_end + 1 : header_end + 1 + size]
        pos = header_end + 1 + size + 1

        src_label, rest = path.removeprefix(SKILLS_DIR).split("/", 1)
        target = dest / LABELS[src_label] / INVALID_CHARS.sub("_", rest)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


def _git(cwd: str, *args: str, stdin: str | None = None) -> str:
    result = subprocess.run(["git", *args], cwd=cwd, input=stdin, capture_output=True, text=True, encoding="utf-8")
    if result.returncode != 0:
        raise RuntimeError(f"git failed: {result.stderr.strip()}")
    return result.stdout


SOURCES = {"malskillbench": fetch_malskillbench}
