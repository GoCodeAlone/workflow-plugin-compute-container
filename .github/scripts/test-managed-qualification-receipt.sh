#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
pkg=github.com/GoCodeAlone/workflow-plugin-compute-container/container
root=TestManagedContainerdRuntimeRealQualification
start=$(jq -cn --arg p "$pkg" '{Package:$p,Action:"start"}')
run=$(jq -cn --arg p "$pkg" --arg t "$root" '{Package:$p,Test:$t,Action:"run"}')
pass=$(jq -cn --arg p "$pkg" --arg t "$root" '{Package:$p,Test:$t,Action:"pass"}')
finish=$(jq -cn --arg p "$pkg" '{Package:$p,Action:"pass"}')
output=$(jq -cn --arg p "$pkg" --arg t "$root" '{Package:$p,Test:$t,Action:"output",Output:"fixture"}')
verify() { printf '%s\n' "$@" | jq -se -f verify-managed-qualification-receipt.jq >/dev/null; }
reject() { if verify "$@"; then printf 'unexpected accepted receipt\n' >&2; exit 1; fi; }
verify "$start" "$run" "$output" "$pass" "$finish"
reject "$start" "$finish"
reject "$start" "$run" "$(jq -c '.Action="skip"' <<< "$pass")" "$finish"
reject "$start" "$run" "$(jq -c '.Action="fail"' <<< "$pass")" "$finish"
reject "$start" "$run" "$pass" "$(jq -c '.Test="OtherTest"' <<< "$pass")" "$finish"
reject "$start" "$run" "$(jq -c '.Package="unexpected"' <<< "$pass")" "$finish"
reject "$start" "$run" "$pass" "$pass" "$finish"
reject "$start" "$pass" "$run" "$finish"
reject "$start" "$run" "$(jq -c '.Action="unknown"' <<< "$pass")" "$pass" "$finish"
reject "$start" "$run" "$pass"
printf 'managed qualification receipt: positive and nine negative cases passed\n'
