"""Small, fixed replay inputs for pipeline tests."""

from pathlib import Path
from shutil import copyfile

from paramfence.common.io import read_jsonl
from paramfence.data.dataset import load_cases

SAMPLES = Path(__file__).resolve().parents[1] / "data" / "synthetic"


def demo_data():
    return load_cases(SAMPLES / "pairs.jsonl"), read_jsonl(SAMPLES / "fixtures.jsonl")


def create_demo(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    for name in ("pairs.jsonl", "fixtures.jsonl", "replay.json"):
        copyfile(SAMPLES / name, directory / name)
    return directory
