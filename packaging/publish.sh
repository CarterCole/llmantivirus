#!/bin/sh
# Commit one generated file to a packaging repository (the Homebrew tap or
# the Scoop bucket) with an SSH deploy key, from the release workflow.
#
#   DEPLOY_KEY=... packaging/publish.sh <owner/repo> <file> <path in the repo>
set -eu

if [ $# -ne 3 ] || [ -z "${DEPLOY_KEY:-}" ]; then
	sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
fi
repo=$1 file=$2 dest=$3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

printf '%s\n' "$DEPLOY_KEY" > "$work/key"
chmod 600 "$work/key"
gh api meta --jq '.ssh_keys[]' | sed 's/^/github.com /' > "$work/known_hosts"
export GIT_SSH_COMMAND="ssh -i $work/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$work/known_hosts"

git clone --depth 1 "git@github.com:$repo.git" "$work/repo"
mkdir -p "$(dirname "$work/repo/$dest")"
cp "$file" "$work/repo/$dest"
cd "$work/repo"
git add "$dest"
if git diff --cached --quiet; then
	echo "$repo already has this $dest"
	exit 0
fi
git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
	commit -q -m "llmantivirus ${GITHUB_REF_NAME#v}"
git push -q
echo "updated $dest in $repo"
