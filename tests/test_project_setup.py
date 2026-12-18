
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_scoring_config():
    path = ROOT / "config" / "scoring.yaml"

    with path.open(encoding="utf-8") as file:
        config = yaml.safe_load(file)

    weights = config["weights"]

    assert abs(sum(weights.values()) - 1.0) < 0.000001
    assert config["scoring"]["minimum"] == 0
    assert config["scoring"]["maximum"] == 100


def test_controls_config():
    path = ROOT / "config" / "controls.yaml"

    with path.open(encoding="utf-8") as file:
        config = yaml.safe_load(file)

    assert len(config["controls"]) > 0

    for control in config["controls"]:
        assert "id" in control
        assert "name" in control
