"""
download_data.py
================
Downloads and extracts the official OTRF Security-Datasets APT29 (Day 1)
telemetry dataset (~13.9 MB zip -> ~367 MB JSON) into ./datasets/apt29/.

Usage:
    python download_data.py
"""

import os
import urllib.request
import zipfile

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(BASE_DIR, "datasets", "apt29")
ZIP_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/compound/apt29/day1/apt29_evals_day1_manual.zip"
README_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/compound/apt29/day1/README.md"
TARGET_JSON = os.path.join(OUT_DIR, "apt29_evals_day1_manual_2020-05-01225525.json")


def _progress(block, block_size, total):
    if total <= 0:
        return
    pct = min(100, block * block_size * 100 // total)
    print(f"\r  Downloading... {pct:3d}%", end="", flush=True)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    if os.path.exists(TARGET_JSON):
        print(f"[OK] Dataset already present: {TARGET_JSON}")
        return

    zip_path = os.path.join(OUT_DIR, "apt29_evals_day1_manual.zip")
    readme_path = os.path.join(OUT_DIR, "day1_README.md")

    print("[->] Downloading OTRF APT29 Day 1 dataset (~13.9 MB)...")
    urllib.request.urlretrieve(ZIP_URL, zip_path, reporthook=_progress)
    print("\n[->] Downloading Day 1 README...")
    urllib.request.urlretrieve(README_URL, readme_path)

    print(f"[->] Extracting into {OUT_DIR}...")
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(OUT_DIR)

    os.remove(zip_path)
    print(f"[OK] Ready: {TARGET_JSON}")


if __name__ == "__main__":
    main()
