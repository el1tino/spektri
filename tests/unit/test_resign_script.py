"""tools/resign.sh: signs unsigned pushed commits with the owner's key, or changes nothing."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "resign.sh"
OWNER = ("Daniel Tiihonen", "owner@example.com")

pytestmark = pytest.mark.skipif(
    not (shutil.which("git") and shutil.which("gpg") and shutil.which("sh")),
    reason="needs git, gpg and sh",
)


def run(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=cwd, check=check, capture_output=True, text=True)


def git(cwd: Path, *args: str) -> str:
    return run(cwd, "git", *args).stdout.strip()


def signed(repo: Path, rev: str) -> bool:
    header = git(repo, "cat-file", "commit", rev).split("\n\n", 1)[0]
    return "\ngpgsig" in header


@pytest.fixture
def repos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[Path, Path, Path]]:
    """A bare "GitHub", the owner's clone (with a signing key) and an unsigned clone."""
    gnupg = tmp_path / "g"
    gnupg.mkdir(mode=0o700)
    monkeypatch.setenv("GNUPGHOME", str(gnupg))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)  # ignore this machine's git config
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    run(tmp_path, "gpg", "--batch", "--passphrase", "", "--quick-gen-key",
        f"{OWNER[0]} <{OWNER[1]}>", "ed25519", "sign", "never")  # fmt: skip
    listing = run(tmp_path, "gpg", "--list-secret-keys", "--with-colons").stdout
    fingerprint = next(
        line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr")
    )

    origin = tmp_path / "origin.git"
    run(tmp_path, "git", "init", "-q", "--bare", "-b", "main", str(origin))
    owner, other = tmp_path / "owner", tmp_path / "other"
    for clone in (owner, other):
        run(tmp_path, "git", "clone", "-q", str(origin), str(clone))
        git(clone, "config", "user.name", OWNER[0])
        git(clone, "config", "user.email", OWNER[1])
        git(clone, "checkout", "-q", "-B", "main")
    git(owner, "config", "user.signingkey", fingerprint)
    (owner / "f").write_text("a\n")
    git(owner, "add", "f")
    git(owner, "commit", "-q", "-S", "-m", "base")
    git(owner, "push", "-q", "-u", "origin", "main")
    git(other, "pull", "-q", "origin", "main")
    yield origin, owner, other
    run(tmp_path, "gpgconf", "--kill", "gpg-agent", check=False)


def push_unsigned(other: Path, *messages: str, author: tuple[str, str] = OWNER) -> None:
    for message in messages:
        with (other / "f").open("a") as handle:
            handle.write(message + "\n")
        git(other, "-c", f"user.name={author[0]}", "-c", f"user.email={author[1]}",
            "commit", "-q", "-am", message)  # fmt: skip
    git(other, "push", "-q", "origin", "main")


def resign(owner: Path) -> subprocess.CompletedProcess[str]:
    return run(owner, "sh", str(SCRIPT), "main", check=False)


def test_signs_unsigned_commits_and_pushes_them(repos: tuple[Path, Path, Path]) -> None:
    origin, owner, other = repos
    push_unsigned(other, "one", "two")
    tree = git(origin, "rev-parse", "main^{tree}")
    result = resign(owner)
    assert result.returncode == 0, result.stderr
    assert "signed and pushed 2 commit(s)" in result.stdout
    assert all(signed(origin, f"main~{n}") for n in range(3))
    assert git(origin, "rev-parse", "main^{tree}") == tree  # same files
    assert git(origin, "log", "-1", "--format=%an <%ae> %cn <%ce>", "main") == (
        f"{OWNER[0]} <{OWNER[1]}> {OWNER[0]} <{OWNER[1]}>"
    )
    again = resign(owner)
    assert again.returncode == 0 and "Nothing to do" in again.stdout


def test_stops_on_another_identity(repos: tuple[Path, Path, Path]) -> None:
    origin, owner, other = repos
    push_unsigned(other, "bot", author=("Someone Else", "else@example.com"))
    before = git(origin, "rev-parse", "main")
    result = resign(owner)
    assert result.returncode == 1 and "someone other than" in result.stderr
    assert git(origin, "rev-parse", "main") == before


def test_a_failed_signing_changes_nothing(repos: tuple[Path, Path, Path]) -> None:
    origin, owner, other = repos
    push_unsigned(other, "one")
    git(owner, "config", "user.signingkey", "DEADBEEF")
    before = git(origin, "rev-parse", "main")
    result = resign(owner)
    assert result.returncode == 1 and "signing failed" in result.stderr
    assert git(origin, "rev-parse", "main") == before
    assert git(owner, "rev-parse", "HEAD") == before
    assert not (owner / ".git" / "rebase-merge").exists()


def test_pushes_an_earlier_signed_copy_that_never_reached_github(
    repos: tuple[Path, Path, Path],
) -> None:
    origin, owner, other = repos
    push_unsigned(other, "one")
    git(owner, "pull", "-q", "origin", "main")
    git(owner, "rebase", "-q", "--exec", "git commit -q --amend --no-edit -S", "HEAD~1")
    result = resign(owner)
    assert result.returncode == 0 and "never pushed" in result.stdout
    assert git(origin, "rev-parse", "main") == git(owner, "rev-parse", "HEAD")
    assert signed(origin, "main")


def test_a_pull_that_updates_the_script_does_not_disturb_the_run(
    repos: tuple[Path, Path, Path],
) -> None:
    origin, owner, other = repos
    # The script is in the repository, and the run's own pull brings a new version of it.
    for clone in (owner, other):
        (clone / "tools").mkdir()
        git(clone, "pull", "-q", "origin", "main")
    (owner / "tools" / "resign.sh").write_bytes(SCRIPT.read_bytes())
    git(owner, "add", "tools")
    git(owner, "commit", "-q", "-S", "-m", "add the script")
    git(owner, "push", "-q", "origin", "main")
    git(other, "pull", "-q", "origin", "main")
    (other / "tools" / "resign.sh").write_text("#!/bin/sh\necho replaced\n" + "#\n" * 500)
    git(other, "commit", "-q", "-am", "change the script")
    push_unsigned(other, "one")
    result = run(owner, "sh", "tools/resign.sh", "main", check=False)
    assert result.returncode == 0, result.stderr
    assert "signed and pushed 2 commit(s)" in result.stdout and "replaced" not in result.stdout
    assert (owner / "tools" / "resign.sh").read_text().startswith("#!/bin/sh\necho replaced")
    assert signed(origin, "main") and signed(origin, "main~1")
