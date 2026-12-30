import json
import random
import shutil
from dataclasses import dataclass
from pathlib import Path

LABELS = ("benign", "malicious")


@dataclass(frozen=True)
class Sample:
    id: str
    path: Path
    label: str
    category: str = ""

    @property
    def malicious(self) -> bool:
        return self.label == "malicious"

    def files(self) -> list[Path]:
        if self.path.is_file():
            return [self.path]
        return sorted(p for p in self.path.rglob("*") if p.is_file())


def load_dataset(root: Path) -> list[Sample]:
    """Load samples laid out as <root>/<label>/<sample>, where a sample is a file or folder.

    An optional <root>/categories.json maps sample ids to attack categories.
    """
    categories_file = root / "categories.json"
    categories = json.loads(categories_file.read_text(encoding="utf-8")) if categories_file.exists() else {}
    samples = []
    for label in LABELS:
        folder = root / label
        if not folder.is_dir():
            continue
        for path in sorted(folder.iterdir()):
            sample_id = f"{label}/{path.name}"
            samples.append(Sample(sample_id, path, label, categories.get(sample_id, "")))
    if not samples:
        raise ValueError(f"no samples found in {root}")
    return samples


def sample_dataset(root: Path, dest: Path, size: int, seed: int = 1) -> int:
    """Copy size samples from root into dest, half of each label, with their categories."""
    samples = load_dataset(root)
    rng = random.Random(seed)
    picked = [s for label in LABELS for s in rng.sample([s for s in samples if s.label == label], size // 2)]
    if dest.exists():
        shutil.rmtree(dest)
    for s in picked:
        target = dest / s.id
        if s.path.is_dir():
            shutil.copytree(s.path, target)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(s.path, target)
    categories = {s.id: s.category for s in picked if s.category}
    (dest / "categories.json").write_text(json.dumps(categories, indent=1))
    return len(picked)
