#!/bin/bash
# THE FLEET'S LANDING SCRIPT - the record of it. Every lane lands through a copy that lives at
# /workspace/push.sh, and /workspace is scratch: it does not survive a rebuild. On a fresh box this
# file is where the copy comes from, and a box without it has no landing path at all:
#
#     cp tools/push.sh /workspace/push.sh && chmod +x /workspace/push.sh
#
# WHAT IT LEARNED ON 2027-01-02
#   * A clone that is behind origin/main while its tree still carries work is now REFUSED, exit 11,
#     naming how many commits behind it is and the paths it would have landed. Before, that state
#     printed "origin/main already carries <sha>, so this landing is done" and exited 0: a true
#     statement about the clone and a false one about the tree, and the sentence that stops a lane
#     from checking. Measured on beaconhunter - 23 commits behind, a full tree of work, exit 0 -
#     and the honest answer is "fetch, put the work on the current base, land again". A clean tree
#     in the same state still exits 0, because then the landing really is done.
#
# WHAT IT ALREADY CARRIED, WITH ITS OWN DATE (each comment below says what was measured)
#   * 2027-01-01 - no landing runs behind a background repack: a git command reading a pack while a
#     repack writes it leaves a repository that looks fine until it does not, and no page guard
#     catches that.
#   * 2027-01-01 - the write is proven with a dry-run push BEFORE anything is staged: a commit that
#     exists and cannot be pushed is the state to avoid, and ls-remote passes on a repository this
#     box cannot actually write to.
#   * 2026-12-31 - land by pushing directly, never by fetch-and-rebase: a rebase of an already
#     landed commit stranded keyhawk twice in one day. A landing that is behind is refused with both
#     commits named, and a person merges it.
# usage: push.sh <repo-dir> <commit message> [path ...] | --all [--dry-run]
#   With paths: stage exactly those paths.
#   With --all: stage the whole tree, which sweeps in anything another process wrote
#   there - the print below says what. Without paths and without --all it refuses,
#   because a command that can commit by accident is not a command you can inspect.
#   --dry-run stages nothing, commits nothing, and prints what it would do.
#
# WHY THIS FILE SETS THE IDENTITY ITSELF
# This sandbox runs every git command with core.hooksPath=/dev/null on the command
# line (GIT_CONFIG_PARAMETERS carries it), so pre-commit hooks never run here, in
# any repository. With no identity configured, git in this environment falls back
# to "Instinct Agent <agent@instinct.com>" - so a commit made without one would be
# authored as an agent, on his public repositories, under his account. Both facts
# were measured, not read: a marker-file hook never ran, and `git var
# GIT_AUTHOR_IDENT` with nothing set prints that identity.
#
# So: the identity is set here and nowhere else. Environment variables beat
# .git/config, beat any -c on the command line, and beat that fallback, so there
# is no place left to type it. The repository's own identity guard then runs on
# what the commit would carry, before the commit where it supports that, and after
# it where it does not. A commit that does not read back as his is never pushed.
#
#   PUSH_SH_STOP_BEFORE_PUSH=1   stage, guard, commit, read back, then stop
#                                (proves the guards without a network push)
#
# THE SHAPE: push directly, never rebase a landing. Before anything is staged, a dry-run push
# proves this box can write, and an ancestry check refuses a landing that is behind origin.
# After the push, origin/main is read back with ls-remote rather than trusted from the exit
# status. sakshi's shape, adopted fleet-wide on 2026-12-31 after a fetch-and-rebase stranded
# keyhawk mid-rebase twice and left a commit that existed and could not be pushed.
#   --allow-unstaged             do not refuse when the tree carries edits the
#                                commit leaves behind; the skipped files are printed
set -euo pipefail
d=$1; msg=$2; shift 2
# A background repack must never run behind a landing. Measured 2027-01-01 in dangle: a git
# command read .git/objects/pack/pack-9671...pack while a repack was writing it ("file is not
# a GIT packfile"). The landing completed and git fsck was clean, and that is the problem - a
# pack read during a repack can leave a repository that looks fine until it does not, and no
# guard on a page catches it. Auto-gc fires on its own schedule inside clones nobody
# configured, which is most of them, so it is off here: the one path every landing takes.
git -C "$d" config gc.auto 0
git -C "$d" config maintenance.auto false
allow_unstaged=0
dry_run=0
stage_all=0
paths=()
for arg in "$@"; do
  case "$arg" in
    --allow-unstaged) allow_unstaged=1 ;;
    --dry-run)        dry_run=1 ;;
    --all)            stage_all=1 ;;
    --allow-untracked) allow_untracked=1 ;;
    *)                paths+=("$arg") ;;
  esac
done

if [ "$dry_run" = "1" ]; then
  # A dry run that can commit is not a dry run. This branch writes nothing at all: it reads
  # the status and says what a real run would carry.
  echo "push.sh: DRY RUN - nothing staged, nothing committed" >&2
  if [ "${#paths[@]}" -gt 0 ]; then
    echo "push.sh: would stage exactly: ${paths[*]}" >&2
    git -C "$d" status --short -- "${paths[@]}" | sed 's/^/  /' >&2
  elif [ "$stage_all" = "1" ]; then
    echo "push.sh: would stage the whole tree:" >&2
    git -C "$d" status --short | sed 's/^/  /' >&2
  else
    echo "push.sh: no paths and no --all, so a real run would refuse" >&2
  fi
  exit 0
fi

if [ "${#paths[@]}" -eq 0 ] && [ "$stage_all" = "0" ]; then
  echo "push.sh: REFUSED - no paths given. Pass the paths to commit, or --all to stage the" >&2
  echo "  whole tree deliberately, or --dry-run to look without writing." >&2
  exit 9
fi

name=$(basename "$d")

# One gate at a time on this box. Two Chrome-driven gates running at once compete for a
# socket neither owns: on 2026-12-30 a guard that passes in 26 seconds on an empty box hung
# for a hundred seconds twice while another check_all ran. push.sh is the one path every
# lane already goes through, so the lock is taken here rather than asking every lane to
# change how it invokes its gate. A refusal names the holder (pid, directory, start time);
# a lock whose holder is gone is reclaimed with a line saying so.
#   PUSH_SH_LOCK_WAIT=0    refuse immediately instead of queueing behind the holder
# One gate at a time on this box, held with flock rather than a pid file: the kernel
# releases the lock when its holder exits, so a held lock already means a live holder, and
# kill(pid, 0) would call a zombie or a reused pid alive. Two browser-driven gates at once
# on a 1.99 GB box is how a lane runs out of memory and a guard hangs looking broken.
#   PUSH_SH_LOCK_WAIT=0    refuse immediately instead of queueing behind the holder
lock_wait=${PUSH_SH_LOCK_WAIT:-300}
if [ -n "${GATE_LOCK_HELD:-}" ]; then
  echo "push.sh: running under the box gate lock its parent holds" >&2
elif [ ! -x /usr/bin/flock ]; then
  # Fail open, loudly: a missing helper must not block every lane's push, but a push that
  # ran without the lock should say so rather than look serialized.
  echo "push.sh: WARNING no flock(1), so this push runs WITHOUT the box gate lock" >&2
else
  exec 9>/workspace/.gate.lock
  if ! flock -w "$lock_wait" 9; then
    echo "push.sh: REFUSED - the box gate lock is held and did not free within ${lock_wait}s." >&2
    if [ -f /workspace/.gate.holder ]; then
      echo "  holder: $(cat /workspace/.gate.holder)" >&2
    fi
    echo "  A gate is running on this box, so this push waits for it rather than starting a" >&2
    echo "  second browser into the same contention. Re-run when it finishes." >&2
    exit 8
  fi
  export GATE_LOCK_HELD=1
  echo "push.sh: box gate lock held (pid $$)" >&2
  printf '{"pid": %d, "label": "push.sh %s", "cwd": "%s", "started": %s}\n' \
    "$$" "$name" "$PWD" "$(date +%s)" > /workspace/.gate.holder
  trap 'rm -f /workspace/.gate.holder' EXIT
fi

# PUSH_SH_TOKEN exists so the failure paths can be proved: a deliberately wrong token makes the
# dry-run and the read-back fail on demand, without touching the real credential.
TOKEN=${PUSH_SH_TOKEN:-$(cat /workspace/.secrets/gh_token)}
url="https://x-access-token:$TOKEN@github.com/Samrudh2006/$name.git"

IDENT_NAME="Venkata Satya Samrudh Dwivedula"
IDENT_EMAIL="samrudhdwivedula12@gmail.com"
export GIT_AUTHOR_NAME="$IDENT_NAME"
export GIT_AUTHOR_EMAIL="$IDENT_EMAIL"
export GIT_COMMITTER_NAME="$IDENT_NAME"
export GIT_COMMITTER_EMAIL="$IDENT_EMAIL"

# Belt and braces: a clone that carries it can also commit correctly by hand, and
# the guards below that read `git config` rather than `git var` see it too.
git -C "$d" config user.name "$IDENT_NAME"
git -C "$d" config user.email "$IDENT_EMAIL"

# BEFORE anything is staged, two questions that are cheap here and expensive later.
#
# Can this box write? A dry-run push answers it; `git ls-remote` does not, because it passed
# with a broken askpass on a public repository and the failure only surfaced after the gates had
# run and the commit existed. A commit that exists and cannot be pushed is the state to avoid.
#
# Has the remote moved? If origin's main is not an ancestor of HEAD, this landing is behind
# another one. Refuse, name both commits, and let a person merge. Never rebase a landing: a
# fetch-and-rebase replays an already-landed commit onto a stale FETCH_HEAD, stops mid-rebase and
# strands .git/rebase-merge behind - which is what happened to keyhawk twice on 2026-12-31. Never
# force: another lane may have landed something real.
# `|| true`: a repository that cannot be read makes ls-remote exit non-zero, and under set -e
# that killed the script before the refusal below could say why.
remote_sha=$(git -C "$d" ls-remote "$url" main 2>/dev/null | cut -f1 | head -1 || true)
# A clone in a directory named anything but the repository makes $url point at a repository that
# does not exist, ls-remote returns nothing, and this script used to carry on and exit with no
# message and no commit - twice on 2026-12-31, looking like a lock problem. The name it resolved
# is printed either way, and an empty remote is a refusal.
if [ -z "$remote_sha" ]; then
  if ! git -C "$d" ls-remote "$url" >/dev/null 2>&1; then
    echo "push.sh: REFUSED - https://github.com/Samrudh2006/$(basename "$d").git could not be read, so this script does not know what it would" >&2
    echo "  be pushing to. It derives the repository from the directory name: this clone is" >&2
    echo "  $(basename "$d"), so it tried Samrudh2006/$(basename "$d"). Clone into a directory named" >&2
    echo "  exactly like the repository, or run push.sh from such a clone." >&2
    exit 15
  fi
fi
head_sha=$(git -C "$d" rev-parse HEAD)
if [ -n "$remote_sha" ] && [ "$remote_sha" != "$head_sha" ]; then
  if ! git -C "$d" cat-file -e "$remote_sha^{commit}" 2>/dev/null; then
    git -C "$d" fetch -q "$url" main || true
    fetched=$(git -C "$d" rev-parse FETCH_HEAD 2>/dev/null || echo "")
    [ "$fetched" = "$remote_sha" ] || {
      echo "push.sh: REFUSED - origin/main is at $remote_sha and this clone cannot read that" >&2
      echo "  commit, so it cannot be shown to be behind HEAD. Nothing staged, nothing committed." >&2
      exit 10
    }
  fi
  if ! git -C "$d" merge-base --is-ancestor "$remote_sha" HEAD 2>/dev/null; then
    # Read the state back before refusing: if origin already carries this HEAD, the work exists
    # and there is nothing to land. A refusal that is not true is worse than a pass - the next
    # run treats the work as undone and does it twice.
    if git -C "$d" merge-base --is-ancestor HEAD "$remote_sha" 2>/dev/null; then
      # HEAD sitting on origin/main's history is a fact about this CLONE, not about the tree: a
      # clone that is simply behind satisfies it too. Measured 2027-01-02 on beaconhunter - 23
      # commits behind with a tree full of work - and this branch printed "the landing is done"
      # and exited 0, which is the message that stops a lane from checking. So ask the tree before
      # answering: work still here means a stale base to fetch and re-apply, and that is a
      # refusal, not a completion.
      behind=$(git -C "$d" rev-list --count "HEAD..$remote_sha" 2>/dev/null || echo "?")
      pending=$(git -C "$d" status --porcelain --untracked-files=normal 2>/dev/null || true)
      if [ -n "$pending" ]; then
        echo "push.sh: REFUSED - origin/main is $behind commit(s) ahead of HEAD ($head_sha), and this tree still carries work to land:" >&2
        printf '%s\n' "$pending" | head -20 | sed 's/^/  /' >&2
        echo "  Nothing was staged, committed or pushed. This is a stale clone, not a finished landing:" >&2
        echo "  fetch origin/main, put this work on top of it (git -C $d reset --hard origin/main and" >&2
        echo "  re-apply it, or git -C $d merge $remote_sha), then run push.sh again." >&2
        exit 11
      fi
      echo "push.sh: origin/main already carries $head_sha, and this tree has nothing left to land; nothing to stage and nothing to push"
      exit 0
    fi
    echo "push.sh: REFUSED - origin/main ($remote_sha) is not behind HEAD ($head_sha)." >&2
    echo "  Another landing is ahead of this one. Nothing staged, nothing committed, nothing forced." >&2
    echo "  Merge it by hand (git -C $d merge $remote_sha), resolve, then run push.sh again." >&2
    exit 11
  fi
fi

if ! git -C "$d" push --dry-run -q "$url" HEAD:main 2>/tmp/push-dryrun.err; then
  # Before refusing, ask whether the work is already on the remote: a dry-run can fail while an
  # earlier push of the same HEAD succeeded, and the honest message is then "it exists", not
  # "I cannot write".
  if [ "$(git -C "$d" ls-remote "$url" main 2>/dev/null | cut -f1 | head -1 || true)" = "$(git -C "$d" rev-parse HEAD)" ]; then
    echo "push.sh: the dry-run failed but origin/main already carries $(git -C "$d" rev-parse --short HEAD); nothing was written and nothing needs to be"
    exit 0
  fi
  echo "push.sh: REFUSED - this box cannot write to $name before anything is staged:" >&2
  sed 's/^/  /' /tmp/push-dryrun.err >&2
  echo "  A dry-run push says so in a second; the gates say so after two minutes." >&2
  exit 12
fi

# git decides a file is unmodified from its stat data, so a file rewritten to the same size in the
# same second keeps the stat data the index remembers and `git add` below skips it silently.
# --really-refresh re-stats every path and marks the ones whose stat data is stale as needing an
# update, which is what makes the add look at them; measured 2027-01-02, a file whose index blob was
# the pre-edit one went from "add skips it" to "add stages it" with one call, no per-path loop. Its
# exit status is 1 when it found paths to update, which is the normal case here, so it is not a
# failure and must not be read as one.
git -C "$d" update-index --really-refresh >/dev/null 2>&1 || true

if [ "${#paths[@]}" -gt 0 ]; then
  git -C "$d" add -- "${paths[@]}"
else
  git -C "$d" add -A
  echo "push.sh: --all given, staged the whole tree:" >&2
  git -C "$d" diff --cached --name-only | sed 's/^/  /' >&2
fi

# git decides a file is unmodified from its stat data, so a file rewritten to the same size in the
# same second keeps the stat data the index already remembers: `git add` above skips it, the old blob
# stays in the index, and every comparison below refuses a tree that is staged correctly - identically
# on every retry, because a retry does not change the stat data either. Measured 2027-01-02 in four
# repositories in one night, in four different costumes: a skipped add, a staged record a landing then
# rewrote, a sweep that wrote a record it also hashed, and this script handing the repair back to a
# person on every landing.
#
# The refresh above is the cheap repair and it covers a stale stat. This pin is the fallback for what a
# refresh cannot fix - an index blob that genuinely differs from the disk after the add - and it is the
# same repair dastavej's land.py and shruti's land.py use. Nothing that matches is touched, and a path
# gone from the disk is left to `git add`, so a deletion is not resurrected into the index.
pinned=0
while IFS= read -r -d '' f; do
  [ -n "$f" ] || continue
  [ -f "$d/$f" ] || continue
  index=$(git -C "$d" rev-parse ":$f" 2>/dev/null || echo none)
  working=$(git -C "$d" hash-object "$d/$f" 2>/dev/null || echo none)
  if [ "$index" != "$working" ]; then
    blob=$(git -C "$d" hash-object -w "$d/$f") || {
      echo "push.sh: REFUSED - could not write the blob for $f" >&2
      exit 15
    }
    mode=$(git -C "$d" ls-files -s -- "$f" | cut -d' ' -f1)
    if ! git -C "$d" update-index --cacheinfo "${mode:-100644},$blob,$f"; then
      echo "push.sh: REFUSED - could not pin $f to the bytes on disk" >&2
      exit 15
    fi
    pinned=$((pinned+1))
  fi
done < <(git -C "$d" ls-files -z)
if [ "$pinned" -gt 0 ]; then
  echo "push.sh: pinned $pinned file(s) whose stat data had made git skip them" >&2
fi

# A tree compared against HEAD cannot see a file HEAD never knew about, and `add -A` cannot
# stage one that .gitignore excludes. ioctrace shipped a changelog describing a module and a
# test that were not in the commit for exactly this reason, while its check printed the strong
# sentence "the tree matches HEAD". So the untracked set is asked for separately, by name.
untracked=$(git -C "$d" status --porcelain --untracked-files=all | grep -E '^\?\?' | cut -c4- || true)
ignored=$(git -C "$d" status --porcelain --untracked-files=all --ignored | grep -E '^!!' | cut -c4- || true)
if [ -n "$untracked" ] || [ -n "$ignored" ]; then
  if [ -n "$untracked" ]; then
    echo "push.sh: these files are in the tree, are not in HEAD, and are NOT in this commit:" >&2
    echo "$untracked" | sed 's/^/  /' >&2
  fi
  if [ -n "$ignored" ]; then
    echo "push.sh: these files exist but .gitignore keeps them out, so they cannot be in this" >&2
    echo "  commit either. If one of them belongs in the repository, name it with -f:" >&2
    echo "$ignored" | sed 's/^/  /' >&2
  fi
  # Only the untracked set blocks: an ignored file is a build artefact by design, and --all has
  # never meant "including .gitignore's exclusions". A `??` file is the ioctrace case - a new file
  # that is in the tree and not in the commit while the check says the tree matches HEAD.
  if [ -n "$untracked" ] && [ "${stage_all:-0}" = "1" ] && [ "${allow_untracked:-0}" != "1" ]; then
    echo "push.sh: REFUSED - --all means the whole tree, and the untracked files above are not in it." >&2
    echo "  Stage the ones that belong by path, or pass --allow-untracked deliberately." >&2
    exit 14
  fi
fi

# A tree identical to HEAD has no commit to make; a guard would rightly report
# "nothing to check", which reads as a failure. Say it plainly, and still push
# whatever is already committed.
if git -C "$d" diff --cached --quiet; then
  have_commit=0
  echo "push.sh: nothing staged, so no new commit" >&2
else
  have_commit=1
fi

guard="$d/scripts/check_commit_identity.py"
# Not every repository's guard takes the staged-identity flag: dastavej's takes a
# count, pramana's ignores flags. Passing the wrong argument to one of those is a
# crash, and a crash in a guard reads as a refusal, so ask which shape it is.
guard_supports_staged=0
if [ -f "$guard" ] && grep -q -- '--staged-identity' "$guard"; then
  guard_supports_staged=1
fi

if [ "$have_commit" = "1" ] && [ "$guard_supports_staged" = "1" ]; then
  if ! ( cd "$d" && python3 scripts/check_commit_identity.py --staged-identity ); then
    echo "push.sh: REFUSED before committing - the identity guard above names what is wrong." >&2
    exit 3
  fi
fi

# The one guard that lived only in a pre-commit hook, and no hook runs here.
if [ "$have_commit" = "1" ] && [ -f "$d/scripts/check_staged.py" ]; then
  if ! ( cd "$d" && python3 scripts/check_staged.py --intends-all ); then
    if [ "$allow_unstaged" = "1" ]; then
      echo "push.sh: --allow-unstaged given, committing without the files named above" >&2
    else
      echo "push.sh: REFUSED before committing - the staging guard above names what would be left out." >&2
      exit 4
    fi
  fi
fi

# The same comparison before the commit, against the index: a NUL blob of the right size that
# git is about to commit is cheaper to refuse than to unwind.
if [ "$have_commit" = "1" ]; then
  bad=""
  while IFS= read -r -d '' f; do
    [ -n "$f" ] || continue
    [ -f "$d/$f" ] || continue
    staged=$(git -C "$d" rev-parse ":$f" 2>/dev/null || echo "none")
    working=$(git -C "$d" hash-object "$d/$f")
    if [ "$staged" != "$working" ]; then
      bad="${bad}
  $f: index has $staged, working tree has $working"
    fi
  done < <(git -C "$d" diff --cached --name-only -z)
  if [ -n "$bad" ]; then
    echo "push.sh: REFUSED before committing. These staged files do not hold the working tree's bytes:$bad" >&2
    echo "  Re-stage them (touch first, then git add) and run push.sh again." >&2
    exit 7
  fi
fi

if [ "$have_commit" = "1" ]; then
  git -C "$d" commit -q -m "$msg"
fi

# Read it back before anything leaves the machine.
if [ "$have_commit" = "1" ]; then
  read_back=$(git -C "$d" log -1 --format='%an <%ae>|%cn <%ce>')
  if [ "$read_back" != "$IDENT_NAME <$IDENT_EMAIL>|$IDENT_NAME <$IDENT_EMAIL>" ]; then
    echo "push.sh: REFUSED. The commit that just landed reads $read_back" >&2
    exit 5
  fi
fi

# A guard with no staged mode reads history, so it runs now, on a commit that is
# local only. Failing here means nothing is pushed.
if [ "$have_commit" = "1" ] && [ -f "$guard" ] && [ "$guard_supports_staged" = "0" ]; then
  if ! ( cd "$d" && python3 scripts/check_commit_identity.py ); then
    echo "push.sh: REFUSED to push - the identity guard above read the commit back and refused it." >&2
    exit 3
  fi
fi

# Every file the commit carries must have the bytes the working tree has. A blob of NUL bytes
# of the right size passes every size check and every "is it staged" check - the index holds it,
# so git status is clean and the file looks committed. Comparing the committed blob with
# `git hash-object` of the working file is the only comparison that sees it. The working file is
# the source of truth here: if the two disagree, something wrote to one of them and the commit
# is not what a reader would get.
if [ "$have_commit" = "1" ]; then
  bad=""
  while IFS= read -r -d '' f; do
    [ -n "$f" ] || continue
    [ -f "$d/$f" ] || continue
    committed=$(git -C "$d" rev-parse "HEAD:$f" 2>/dev/null || echo "none")
    working=$(git -C "$d" hash-object "$d/$f")
    if [ "$committed" != "$working" ]; then
      bad="${bad}
  $f: commit has $committed, working tree has $working"
    fi
  done < <(git -C "$d" diff-tree --no-commit-id --name-only -r -z HEAD)
  if [ -n "$bad" ]; then
    echo "push.sh: REFUSED. These files in the commit do not hold the working tree's bytes:$bad" >&2
    echo "  A NUL-filled blob of the right size passes every size and staging check; this is the" >&2
    echo "  comparison that sees it. Re-stage the file and commit again." >&2
    exit 7
  fi
fi

# A rebase stashes a dirty tree, and stash is the corruption trigger in this box: three
# truncated loose objects tonight, two of them on a stash pop. So never rebase over a
# dirty tree - refuse and name the files instead.
if [ -n "$(git -C "$d" status --porcelain --untracked-files=no)" ]; then
  echo "push.sh: REFUSED to rebase with a dirty tree. A rebase would stash here, and a stash is" >&2
  echo "  what truncated an object three times tonight. Two ways forward:" >&2
  echo "    commit them  - run push.sh again with no paths, or with these paths named" >&2
  echo "    restore them - git -C <repo> restore <file>, if the change is not wanted" >&2
  echo "  Files still carrying changes:" >&2
  git -C "$d" status --short --untracked-files=no | sed 's/^/  /' >&2
  exit 6
fi

if [ "${PUSH_SH_STOP_BEFORE_PUSH:-0}" = "1" ]; then
  echo "push.sh: stopped before pushing as asked; $(git -C "$d" rev-parse HEAD) carries $IDENT_NAME <$IDENT_EMAIL> as author and committer"
  exit 0
fi

sha=$(git -C "$d" rev-parse HEAD)
want="$IDENT_NAME <$IDENT_EMAIL>"
got_author=$(git -C "$d" log -1 --format='%an <%ae>')
got_committer=$(git -C "$d" log -1 --format='%cn <%ce>')
if [ "$got_author" != "$want" ] || [ "$got_committer" != "$want" ]; then
  echo "push.sh: REFUSED to push. The commit that landed is" >&2
  echo "  author:    $got_author" >&2
  echo "  committer: $got_committer" >&2
  echo "  and both must be $want" >&2
  exit 5
fi

git -C "$d" push -q "$url" HEAD:main

# The push's exit status is a status line; the remote's ref is the blob. Ask it directly.
pushed=$(git -C "$d" ls-remote "$url" main | cut -f1 | head -1)
if [ "$pushed" != "$sha" ]; then
  echo "push.sh: the push exited 0 but origin/main reads $pushed, not $sha." >&2
  echo "  The commit is real and unpushed. Do not re-measure; push it again." >&2
  exit 13
fi
echo "pushed $name: $sha (origin/main confirmed by ls-remote; on top of $(git -C "$d" log --oneline -2 | tail -1 | cut -d' ' -f1)) author+committer: $got_author"
