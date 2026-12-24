import subprocess

import pytest

from rasad import source


def git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


def test_a_clone_at_another_commit_is_refused(tmp_path, monkeypatch):
    origin = tmp_path / "origin"
    origin.mkdir()
    git("init", "-q", "-b", "main", cwd=origin)
    (origin / "rules").mkdir()
    (origin / "rules" / "a.yml").write_text("x: 1\n")
    git("add", ".", cwd=origin)
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "one", cwd=origin)
    head = ["git", "rev-parse", "HEAD"]
    commit = subprocess.run(head, cwd=origin, capture_output=True, text=True).stdout.strip()  # noqa: S603
    git("config", "uploadpack.allowReachableSHA1InWant", "true", cwd=origin)
    monkeypatch.setattr(source, "SOURCES", {"r": (str(origin), commit, ["rules"])})
    out = source.fetch(tmp_path / "data")
    assert (out["r"] / "rules" / "a.yml").exists()
    monkeypatch.setattr(source, "SOURCES", {"r": (str(origin), "0" * 40, ["rules"])})
    with pytest.raises(RuntimeError):
        source.fetch(tmp_path / "data")
