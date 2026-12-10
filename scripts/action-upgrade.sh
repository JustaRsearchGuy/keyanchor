#!/usr/bin/env bash
# Body of the keyanchor GitHub Action in `mode: upgrade`: fetch finished Bitcoin proofs and propose them as a
# pull request from one fixed branch, or with `auto-commit: true` push them as a commit onto the branch the job
# runs on. Waiting proofs and unreachable calendars are normal, never a failed job.
set -uo pipefail
KA="python3 $GITHUB_ACTION_PATH/bin/keyanchor"
BRANCH=keyanchor/bitcoin-proofs
SERVER=${GITHUB_SERVER_URL:-https://github.com}
export GH_TOKEN="$KA_TOKEN" GH_REPO="$GITHUB_REPOSITORY"
export GIT_AUTHOR_NAME="github-actions[bot]" GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"

summary() { printf '%s\n' "$@" >> "$GITHUB_STEP_SUMMARY"; }
finish() { echo "status=$1" >> "$GITHUB_OUTPUT"; summary "$2" "" '```text' "$log" '```'; echo "$2"; exit 0; }
fail() { echo "::error title=keyanchor::$1"; summary "keyanchor upgrade failed: $1"; exit 1; }
# Use the action's token for github.com, replacing any token actions/checkout left in the git config.
auth_git() {
  git -c "http.$SERVER/.extraheader=" \
      -c "http.$SERVER/.extraheader=AUTHORIZATION: basic $(printf 'x-access-token:%s' "$KA_TOKEN" | base64 | tr -d '\n')" "$@"
}

[ -d "$KA_DIR" ] || fail "no keyanchor folder at $KA_DIR (set the dir input)"
git rev-parse --is-inside-work-tree > /dev/null 2>&1 || fail "not a git checkout; run actions/checkout first"
# Forgejo and Gitea run this Action too, but the pull request below is made with GitHub's gh.
if [ "${KA_AUTO_COMMIT:-false}" != true ] && [ -n "${FORGEJO_ACTIONS:-}${GITEA_ACTIONS:-}" ]; then
  fail "pull requests with the proofs need GitHub; here set auto-commit: true (and permissions: contents: write)"
fi

log=$($KA --dir "$KA_DIR" upgrade 2>&1)
code=$?
printf '%s\n' "$log"
summary "### keyanchor upgrade"
case $code in
  0|3) ;;
  *) echo "::warning title=keyanchor::upgrade did not finish (exit $code), for example a calendar or block explorer was unreachable; the next run tries again"
     finish error "Upgrade did not finish (exit $code); nothing committed. The next run tries again." ;;
esac

if [ -z "$(git status --porcelain --untracked-files=all -- "$KA_DIR")" ]; then
  if [ "$code" = 3 ]; then finish pending "No new Bitcoin proofs yet: still waiting for Bitcoin. The next run tries again."
  else finish unchanged "Nothing to upgrade: every proof is already in Bitcoin."; fi
fi

base=$(git symbolic-ref -q --short HEAD)
# A detached HEAD (tag, commit, pull request) is not the tip of a branch: pushing its child onto the default
# branch would carry along whatever else it holds.
if [ "${KA_AUTO_COMMIT:-false}" = true ] && [ -z "$base" ]; then
  fail "auto-commit needs a branch checkout, not a tag, a commit or a pull request; nothing committed"
fi
if [ -z "$base" ] || [ "$base" = "$BRANCH" ]; then  # detached HEAD, or run on the proof branch itself
  base=$(gh repo view "$GITHUB_REPOSITORY" --json defaultBranchRef --jq .defaultBranchRef.name) \
    || fail "cannot find the default branch with gh"
fi

# Commit next to HEAD without moving it, so later steps of the job still see the checked-out branch.
git add -A -- "$KA_DIR" || fail "git add failed"
tree=$(git write-tree) || fail "git write-tree failed"
commit=$(git commit-tree "$tree" -p HEAD -m "keyanchor: add Bitcoin proofs") || fail "git commit failed"

if [ "${KA_AUTO_COMMIT:-false}" = true ]; then
  # Fast-forward only, never --force: a branch that moved during the run is left alone and the next run retries.
  if ! auth_git push -q origin "$commit:refs/heads/$base"; then
    depth=$([ "$(git rev-parse --is-shallow-repository)" = true ] && echo --depth=1 || true)
    if auth_git fetch -q $depth origin "+refs/heads/$base" 2> /dev/null && \
       [ "$(git rev-parse FETCH_HEAD)" != "$(git rev-parse HEAD)" ]; then
      echo "::warning title=keyanchor::$base moved during the run; nothing committed, the next run tries again"
      finish error "$base moved during the run; nothing committed. The next run tries again."
    fi
    fail "cannot push to $base; the workflow needs permissions: contents: write, and a protected branch must allow GitHub Actions to push"
  fi
  echo "commit=$commit" >> "$GITHUB_OUTPUT"
  finish upgraded "Committed the new proofs to $base: $commit"
fi

body=$(printf '%s\n' "Finished Bitcoin proofs for \`$KA_DIR\`, fetched by \`keyanchor upgrade\`. Merge to keep them." \
  "" '```text' "$log" '```' "" "Run: $SERVER/$GITHUB_REPOSITORY/actions/runs/${GITHUB_RUN_ID:-}")

# Same files as the branch already proposes: leave it alone, no force-push, no new notification.
# Shallow only in a shallow checkout: --depth would turn a full clone shallow for later steps of the job.
depth=$([ "$(git rev-parse --is-shallow-repository)" = true ] && echo --depth=1 || true)
if auth_git fetch -q $depth origin "+refs/heads/$BRANCH" 2> /dev/null && \
   [ "$(git rev-parse 'FETCH_HEAD^{tree}')" = "$tree" ]; then
  fresh=false
else
  auth_git push -q --force origin "$commit:refs/heads/$BRANCH" \
    || fail "cannot push $BRANCH; the workflow needs permissions: contents: write"
  fresh=true
fi

url=$(gh pr list --head "$BRANCH" --base "$base" --state open --json url --jq '.[0].url // ""') \
  || fail "cannot list pull requests with gh"
if [ -n "$url" ]; then
  if [ "$fresh" = true ]; then
    gh pr edit "$url" --body "$body" > /dev/null || echo "::warning title=keyanchor::could not update the pull request text"
    note="Updated pull request: $url"
  else
    note="Pull request already open, nothing new since: $url"
  fi
else
  url=$(gh pr create --base "$base" --head "$BRANCH" --title "keyanchor: add Bitcoin proofs" --body "$body") \
    || fail "cannot open the pull request; allow it in Settings → Actions → General → \"Allow GitHub Actions to create and approve pull requests\" and give the workflow permissions: pull-requests: write"
  note="Opened pull request: $url"
fi
echo "pull-request=$url" >> "$GITHUB_OUTPUT"
finish upgraded "$note"
