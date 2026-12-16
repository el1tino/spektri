#!/bin/sh
# Sign the commits that were pushed to GitHub unsigned, with your own signing key, and
# push them back. Nothing else changes: the files, messages and authors stay the same.
#
# One-time setup, in the repository (PowerShell, Git Bash, macOS or Linux):
#     git config alias.resign "!sh tools/resign.sh"
# Then, whenever there are unsigned commits:
#     git resign
#
# It stops without changing anything if a commit names someone other than you, if you
# have uncommitted changes, or if your branch has commits that are not on GitHub.
set -eu

# Run from a copy: the pull below may update this file, and a shell reads its script as
# it goes (on Windows the file could not be replaced while it is open at all). A change
# to this script therefore takes effect on the run after the one that pulled it.
if [ -z "${RESIGN_COPY:-}" ]; then
    copy=$(mktemp "${TMPDIR:-/tmp}/resign.XXXXXX")
    cp "$0" "$copy"
    RESIGN_COPY=$copy exec sh "$copy" "$@"
fi
trap 'rm -f "$RESIGN_COPY"' EXIT

BRANCH=${1:-claude/awesome-mendel-y70v02}
REMOTE=origin

say() { printf '%s\n' "$*"; }
stop() { printf 'Stopped: %s\n' "$*" >&2; exit 1; }
is_signed() { git cat-file commit "$1" | sed '/^$/q' | grep -q '^gpgsig'; }

cd "$(git rev-parse --show-toplevel)"
me="$(git config user.name) <$(git config user.email)>"
[ -n "$(git config user.signingkey || true)" ] || stop "git has no signing key (user.signingkey)"

# A signing run that stopped halfway (for example on a mistyped passphrase).
git_dir=$(git rev-parse --git-dir)
if [ -d "$git_dir/rebase-merge" ] || [ -d "$git_dir/rebase-apply" ]; then
    say "Cancelling an unfinished rebase from an earlier attempt."
    git rebase --abort
fi
[ -z "$(git status --porcelain --untracked-files=no)" ] ||
    stop "you have uncommitted changes; commit or stash them first"

git checkout -q "$BRANCH"
git fetch -q "$REMOTE" "$BRANCH"
remote=$(git rev-parse FETCH_HEAD)

if git merge-base --is-ancestor HEAD "$remote"; then
    git merge -q --ff-only "$remote"
elif ! git merge-base --is-ancestor "$remote" HEAD; then
    # Diverged. Fine only if this is an earlier signed copy whose push did not go through.
    unsigned_here=0
    for c in $(git rev-list "$remote..HEAD"); do is_signed "$c" || unsigned_here=1; done
    if git diff --quiet "$remote" HEAD && [ "$unsigned_here" = 0 ]; then
        say "Your signed copy from an earlier attempt was never pushed. Pushing it now."
        git push -q --force-with-lease="$BRANCH:$remote" "$REMOTE" "$BRANCH"
        say "Done. GitHub now has $(git rev-parse --short HEAD)."
        exit 0
    fi
    stop "your branch and GitHub have different commits; send 'git log --oneline -5' and 'git status'"
fi

# The newest signed commit; everything after it gets signed.
base=""
for c in $(git rev-list HEAD); do
    if is_signed "$c"; then base=$c; break; fi
done
[ -n "$base" ] || stop "no signed commit found to start from"
count=$(git rev-list --count "$base..HEAD")
if [ "$count" = 0 ]; then
    if [ "$(git rev-parse HEAD)" = "$remote" ]; then
        say "Nothing to do: every commit is signed."
    else
        git push -q --force-with-lease="$BRANCH:$remote" "$REMOTE" "$BRANCH"
        say "Everything was signed already; pushed $(git rev-parse --short HEAD)."
    fi
    exit 0
fi
[ -z "$(git rev-list --merges "$base..HEAD")" ] || stop "there are merge commits to sign; do it by hand"

others=$(git log --format='%h %an <%ae> | committer %cn <%ce>' "$base..HEAD" |
    grep -v -F " $me | committer $me" || true)
[ -z "$others" ] || stop "these commits name someone other than $me:
$others"

say "Signing $count commit(s) with your key (git may ask for your passphrase for each):"
git log --reverse --format='  %h %s' "$base..HEAD"
before=$(git rev-parse HEAD)
if ! git rebase -q --exec 'git commit -q --amend --no-edit -S' "$base"; then
    git rebase --abort 2>/dev/null || true
    git reset -q --hard "$before"
    stop "signing failed (a mistyped passphrase?). Nothing changed; run git resign again"
fi

git diff --quiet "$before" HEAD || stop "signing changed the files; nothing was pushed"
for c in $(git rev-list "$base..HEAD"); do
    is_signed "$c" || stop "commit $(git rev-parse --short "$c") is still unsigned; nothing was pushed"
done
git push -q --force-with-lease="$BRANCH:$remote" "$REMOTE" "$BRANCH"
say "Done: signed and pushed $count commit(s). GitHub now has $(git rev-parse --short HEAD)."
