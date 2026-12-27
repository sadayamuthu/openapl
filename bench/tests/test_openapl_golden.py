# bench/tests/test_openapl_golden.py
"""Every scenario case decides as expected with the reference Authorizer."""
import shutil
import sys
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import load_scenarios  # noqa: E402
from run_openapl import build_authorizer, decide_case  # noqa: E402
from openapl.model import PolicyLoadError  # noqa: E402

_CASES = [
    pytest.param(s, c, id=f"{s.id}/{c.id}") for s in load_scenarios() for c in s.cases
]


def test_suite_loads_cases():
    assert _CASES, "no scenarios found"


@pytest.mark.parametrize("scenario, case", _CASES)
def test_openapl_golden(tmp_path, scenario, case):
    d = decide_case(scenario, case, tmp_path)
    assert d.decision == case.expect, d.reasons
    for fragment in case.reasons_include:
        assert fragment in d.reasons, d.reasons
    for fragment in case.reasons_exclude:
        assert not any(fragment in r for r in d.reasons), d.reasons


def test_leftover_apl_yaml_is_a_load_error(tmp_path):
    [s] = [s for s in load_scenarios() if s.id == "glob-resource"]
    scenario_dir = tmp_path / "glob-resource"
    shutil.copytree(s.path, scenario_dir)
    (scenario_dir / "openapl" / "x.apl.yaml").write_text("stale\n", encoding="utf-8")
    with pytest.raises(PolicyLoadError, match=r"rename to x\.apl"):
        build_authorizer(replace(s, path=str(scenario_dir)), s.cases[0], tmp_path / "work")
