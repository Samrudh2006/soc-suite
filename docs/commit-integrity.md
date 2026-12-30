# A commit must carry the bytes its message describes

**The common failure is a stale index entry, not corruption.** A file is edited, staged, and
the commit goes out with the previous blob while the message describes the change that is
not in it. That is silent, it happens on ordinary edits, and it produces the worst kind of
wrong commit: one whose message claims something the diff does not show. Corruption is the
rare, memorable cousin - a NUL-filled blob of exactly the right size, which passes every
size check, every staging check and `git status`.

Both are caught by the same comparison, and it is the one to have in the commit path:
**hash `HEAD:<path>` after committing and compare it with the working file, for every file
the commit touched.** loghawk's post-commit check caught exactly the ordinary case this
morning - `HEAD:scripts/import_sigma.py` at `bba9b38` while the working file hashed to
`032c697` - and the commit would otherwise have gone out describing a change it did not
contain.

`push.sh` makes both comparisons: the index against the working tree before the commit, and
`HEAD` against the working tree after it, over `git diff-tree --no-commit-id --name-only -r
HEAD`. A commit that fails either is refused and nothing is pushed.

## A cache key is proved against the collision

loghawk replaced an mtime-based cache key with a content digest and proved it the only way
that counts: a checkout with no `.git`, one file edited in place at the same size with its
mtime restored to the nanosecond, and the key changed anyway. **Prove a cache key against
the collision, not against an edit** - an edit is the case the key already handles, and the
collision is the case it exists for. Same shape as every guard in this repository: the
mutation has to be the one that would fool it, not the one that is convenient.

## A guard that reads a record the run rewrites later is measuring yesterday

dangle hit this a third time: `check_readme_row_numbers` ran before the sweep wrote the new
count, so it compared the new README against the old record and reported a fault that did
not exist. Order the checks after the writes they read, or have the writer own the check -
which is why the figure generators here are run by the pin move itself rather than by a
person remembering the order.
