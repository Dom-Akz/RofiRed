#!/usr/bin/env bash
set -euo pipefail

# Verify the integrity of the policy files by comparing their sha-256 hash
# against integrity/policy.manifest.json.
#
# BUG FIX: the previous version hard-coded manifest="../integrity/policy.manifest.json"
# (correct only when the caller's cwd is scripts/) while the manifest's own
# "file" entries are root-relative paths such as "policy/MissionPolicy.md"
# (correct only when the caller's cwd is the project root). Those two
# assumptions can't both hold at once, so the script rejected every file
# regardless of content. It now resolves both the manifest and every listed
# file relative to the project root (the parent of this script's own
# directory), so it works the same way no matter where it is invoked from:
#   ./scripts/VerifyPolicy.sh
#   cd scripts && ./VerifyPolicy.sh
#   bash /any/absolute/path/to/scripts/VerifyPolicy.sh
#
# Produces `REJECTED` (exit 1) if:
#   - jq or sha256sum is not available
#   - the manifest file is missing or unreadable
#   - the manifest lists zero files
#   - any listed file is missing
#   - any listed file's hash does not match
# Produces `ACCEPTED` (exit 0) only if every listed file matched.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
project_root="$(cd -- "$script_dir/.." >/dev/null 2>&1 && pwd)"
manifest="$project_root/integrity/policy.manifest.json"

reject() {
	echo "REJECTED"
	exit 1
}

command -v jq >/dev/null 2>&1 || reject
command -v sha256sum >/dev/null 2>&1 || reject

[[ -f "$manifest" ]] || reject

count=$(jq '.files | length' "$manifest" 2>/dev/null) || reject
[[ "$count" -gt 0 ]] || reject

while IFS=$'\t' read -r file hash; do
	full_path="$project_root/$file"
	[ -f "$full_path" ] || reject
	actual=$(sha256sum "$full_path" | cut -d' ' -f1)
	[[ "$actual" == "$hash" ]] || reject
done < <(jq -r '.files[] | [.file, .hash] | @tsv' "$manifest")

echo "ACCEPTED"
exit 0
