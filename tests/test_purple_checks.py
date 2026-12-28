import subprocess, sys, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_results_of_the_purple_checks_are_still_true():
    r = subprocess.run([sys.executable, "lab/purple-checks/run.py", "--no-write"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == (ROOT / "lab/purple-checks/results-2026-12-29.txt").read_text().strip()
