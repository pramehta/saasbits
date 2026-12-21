"""What a release needs, checked on every change: one version everywhere, and a changelog entry for it."""

import re
from pathlib import Path

import saasbits
import saasbits_flask

ROOT = Path(__file__).resolve().parent.parent


def _pyproject_version(path: Path) -> str:
    return re.search(r'^version = "([^"]+)"', path.read_text(), re.M).group(1)  # type: ignore[union-attr]


def test_both_packages_have_one_version():
    v = saasbits.__version__
    assert v == saasbits_flask.__version__
    assert v == _pyproject_version(ROOT / "pyproject.toml") == _pyproject_version(ROOT / "clients/flask/pyproject.toml")


def test_the_version_has_a_changelog_entry_and_unreleased_stays_on_top():
    log = (ROOT / "CHANGELOG.md").read_text()
    assert f"## [{saasbits.__version__}] - " in log
    assert log.index("## [Unreleased]") < log.index(f"## [{saasbits.__version__}]")
