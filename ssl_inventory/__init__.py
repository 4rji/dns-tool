"""Offline inventory using the assessment engine in this project."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT
DOMAINS = TOOL / "domains.txt"
POLICY = TOOL / "policies" / "cnsa.yaml"
SAMPLES = ROOT / "ssl_inventory" / "samples"
