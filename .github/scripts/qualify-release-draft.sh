#!/usr/bin/env bash
# Observe the existing draft only. Publication is a separate reviewed operation.
set -euo pipefail
umask 077
export LC_ALL=C GH_HOST=github.com GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1
phase=input
refuse() { printf 'DRAFT_CUSTODY_REFUSED:%s\n' "$phase" >&2; exit 1; }
trap 'refuse' ERR
[[ $# == 1 && ( "$1" == --preflight || "$1" == --postdraft ) ]] || refuse
mode=$1
repo=GoCodeAlone/workflow-plugin-compute-container
tag=${GITHUB_REF_NAME-}
commit=${GITHUB_SHA-}
run=${GITHUB_RUN_ID-}
attempt=${GITHUB_RUN_ATTEMPT-}
workflow=.github/workflows/release.yml
[[ ${GITHUB_EVENT_NAME-} == push && ${GITHUB_REPOSITORY-} == "$repo" &&
  "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ && ${#tag} -le 64 &&
  ${GITHUB_REF-} == "refs/tags/$tag" && "$commit" =~ ^[a-f0-9]{40}$ &&
  ${GITHUB_WORKFLOW_SHA-} == "$commit" &&
  ${GITHUB_WORKFLOW_REF-} == "$repo/$workflow@refs/tags/$tag" &&
  "$run" =~ ^[1-9][0-9]{0,19}$ && "$attempt" == 1 && ${GITHUB_JOB-} == release &&
  ${RUNNER_TEMP-} == /* && -d "$RUNNER_TEMP" && ! -L "$RUNNER_TEMP" && -O "$RUNNER_TEMP" ]] || refuse
gh_path=$(command -v gh) || refuse
[[ "$gh_path" == /* && -f "$gh_path" && -x "$gh_path" ]] || refuse
for tool in jq sha256sum sha1sum wc mktemp mkdir rm cat ln timeout; do command -v "$tool" >/dev/null || refuse; done
timeout_path=$(command -v timeout) || refuse
[[ "$timeout_path" == /* && -f "$timeout_path" && -x "$timeout_path" ]] || refuse
receipt_dir="$RUNNER_TEMP/container-draft-receipt-$run-$attempt"
preflight_dir="$RUNNER_TEMP/container-draft-preflight-$run-$attempt"
[[ ! -e "$receipt_dir" && ! -L "$receipt_dir" ]] || refuse
if [[ "$mode" == --preflight ]]; then
  [[ ! -e "$preflight_dir" && ! -L "$preflight_dir" ]] || refuse
else
  [[ -d "$preflight_dir" && ! -L "$preflight_dir" && -O "$preflight_dir" &&
    -f "$preflight_dir/receipt.json" && ! -L "$preflight_dir/receipt.json" && -O "$preflight_dir/receipt.json" &&
    $(wc -c <"$preflight_dir/receipt.json") -le 16384 ]] || refuse
fi
scratch=$(mktemp -d "$RUNNER_TEMP/container-draft-custody.XXXXXXXX") || refuse
cleanup() { rm -rf -- "$scratch"; }
trap cleanup EXIT
# Limit each capture to 8 MiB and one JSON document, with 30 s per GET
# plus 5 s kill grace. No response body/token output, retries, or continuation
# after an ambiguous transport result. --slurp pagination still yields one array.
get() {
  local dest=$1; shift
  (ulimit -f 8192; "$timeout_path" --signal=TERM --kill-after=5s 30s "$gh_path" api --method GET "$@" >"$scratch/$dest.raw" 2>/dev/null) || refuse
  [[ $(wc -c <"$scratch/$dest.raw") -le 8388608 ]] || refuse
  jq -ecs 'select(length==1) | .[0]' "$scratch/$dest.raw" >"$scratch/$dest" 2>/dev/null || refuse
}
phase=source
[[ -f "$workflow" && ! -L "$workflow" ]] || refuse
wfsize=$(wc -c <"$workflow")
[[ "$wfsize" -gt 0 && "$wfsize" -le 65536 ]] || refuse
# Git's blob object hash includes the byte-count header; no caller-supplied
# expected hash is accepted. Compare the checked-out workflow with signed
# commit provider contents, rather than self-pinning a workflow SHA literal.
workflow_blob=$({ printf 'blob %s\0' "$((wfsize))"; cat "$workflow"; } | sha1sum)
workflow_blob=${workflow_blob%% *}
[[ "$workflow_blob" =~ ^[a-f0-9]{40}$ ]] || refuse
get tag "repos/$repo/git/ref/tags/$tag"
tag_kind=$(jq -er --arg ref "refs/tags/$tag" 'select(.ref==$ref) | .object.type | select(.=="commit" or .=="tag")' "$scratch/tag") || refuse
tag_object=$(jq -er '.object.sha | select(type=="string" and test("^[a-f0-9]{40}$"))' "$scratch/tag") || refuse
if [[ "$tag_kind" == commit ]]; then
  [[ "$tag_object" == "$commit" ]] || refuse
else
  # An annotated release tag may point directly to the signed commit.
  # Exactly one provider-authoritative immutable object read; nested tags,
  # wrong types, tag names and targets all hold instead of unbounded peeling.
  [[ "$tag_object" != "$commit" ]] || refuse
  get annotated "repos/$repo/git/tags/$tag_object"
  jq -e --arg tag "$tag" --arg object "$tag_object" --arg commit "$commit" '
    .sha==$object and .tag==$tag and .object.type=="commit" and .object.sha==$commit
  ' "$scratch/annotated" >/dev/null || refuse
fi
get main "repos/$repo/git/ref/heads/main"
jq -e --arg commit "$commit" '.ref=="refs/heads/main" and .object.type=="commit" and .object.sha==$commit' "$scratch/main" >/dev/null || refuse
get commit "repos/$repo/git/commits/$commit"
tree=$(jq -er --arg commit "$commit" 'select(.sha==$commit and .verification.verified==true) | .tree.sha | select(type=="string" and test("^[a-f0-9]{40}$"))' "$scratch/commit") || refuse
get workflow "repos/$repo/contents/$workflow?ref=$commit"
jq -e --arg path "$workflow" --arg blob "$workflow_blob" '.type=="file" and .path==$path and .sha==$blob' "$scratch/workflow" >/dev/null || refuse
# Bind the exact provider-authoritative source to this run and attempt.
# Preflight is a point-in-time absence receipt, not a provider-side lease.
# The same tag-bound serialized workflow must pass before GoReleaser starts.
# This cannot prevent an out-of-band actor from creating a release after our
# observation; a later conflict is held, not retried or automatically edited.
jq -nc --arg repo "$repo" --arg tag "$tag" --arg commit "$commit" --arg tree "$tree" \
  --arg workflow_blob "$workflow_blob" --arg workflow_ref "$GITHUB_WORKFLOW_REF" \
  --arg tag_kind "$tag_kind" --arg tag_object "$tag_object" --arg run "$run" --arg attempt "$attempt" \
  '{schema:"container-draft-preflight.v1",repository:$repo,tag:$tag,commit:$commit,tree:$tree,workflow_blob:$workflow_blob,workflow_ref:$workflow_ref,tag_kind:$tag_kind,tag_object:$tag_object,run:$run,attempt:$attempt,job:"release",existing_release_count:0}' >"$scratch/preflight.json"
# Require a complete, typed pagination envelope before either selecting a
# draft or asserting absence. Extra release metadata is not copied/logged.
check_list() {
  jq -e 'type=="array" and length>0 and length<=1000 and all(.[];type=="array" and length<=100 and all(.[];type=="object" and (.tag_name|type)=="string" and (.tag_name|length)>0 and (.id|type)=="number" and .id>0 and .id<=9007199254740991 and (.id|floor)==.id)) and ([.[][]|.id]|length)==([.[][]|.id]|unique|length) and ([.[][]|.tag_name]|length)==([.[][]|.tag_name]|unique|length)' "$scratch/list" >/dev/null || refuse
}
if [[ "$mode" == --preflight ]]; then
  phase=preflight-list
  get list --paginate --slurp "repos/$repo/releases?per_page=100"
  check_list
  jq -e --arg tag "$tag" '[.[][] | select(.tag_name==$tag)] | length==0' "$scratch/list" >/dev/null || refuse
  phase=receipt
  mkdir -- "$preflight_dir" || refuse
  ln -- "$scratch/preflight.json" "$preflight_dir/receipt.json" || refuse
  printf 'DRAFT_CUSTODY_PREFLIGHT_ABSENT_NO_PUBLICATION\n'
  exit 0
fi
jq -es --slurpfile expected "$scratch/preflight.json" 'length==1 and .[0]==$expected[0]' "$preflight_dir/receipt.json" >/dev/null 2>&1 || refuse
phase=local-assets
[[ -d dist && ! -L dist && -f dist/checksums.txt && ! -L dist/checksums.txt ]] || refuse
[[ $(wc -c <dist/checksums.txt) -le 4096 ]] || refuse
declare -A expected=() seen=()
for os in darwin linux windows; do
  for arch in amd64 arm64; do expected["workflow-plugin-compute-container-$os-$arch.tar.gz"]=1; done
done
shopt -s nullglob
for file in dist/*.tar.gz dist/*.zip; do
  name=${file#dist/}
  [[ ${expected[$name]+x} && -f "$file" && ! -L "$file" ]] || refuse
done
: >"$scratch/local.jsonl"
while IFS= read -r row || [[ -n "$row" ]]; do
  [[ "$row" =~ ^([a-f0-9]{64})\ \ ([a-z0-9.-]+)$ ]] || refuse
  digest=${BASH_REMATCH[1]}; name=${BASH_REMATCH[2]}
  [[ ${expected[$name]+x} && ! ${seen[$name]+x} && -f "dist/$name" && ! -L "dist/$name" ]] || refuse
  size=$(wc -c <"dist/$name"); [[ "$size" -gt 0 && "$size" -le 1073741824 ]] || refuse
  actual=$(sha256sum "dist/$name"); [[ ${actual%% *} == "$digest" ]] || refuse
  seen[$name]=1
  jq -nc --arg name "$name" --arg digest "sha256:$digest" --argjson size "$((size))" '{name:$name,size:$size,digest:$digest}' >>"$scratch/local.jsonl"
done <dist/checksums.txt
[[ ${#seen[@]} == 6 ]] || refuse
size=$(wc -c <dist/checksums.txt); [[ "$size" -gt 0 ]] || refuse
digest=$(sha256sum dist/checksums.txt)
jq -nc --arg digest "sha256:${digest%% *}" --argjson size "$((size))" '{name:"checksums.txt",size:$size,digest:$digest}' >>"$scratch/local.jsonl"
jq -sc 'sort_by(.name)' "$scratch/local.jsonl" >"$scratch/local"
phase=draft-list
get list --paginate --slurp "repos/$repo/releases?per_page=100"
check_list
# Reject malformed pagination and require exactly one release for this tag
# across all pages. Preserve upload state, unique numeric IDs and exact bytes.
jq -ec --arg tag "$tag" '
  select(type=="array" and length>0 and all(.[];type=="array"))
  | [ .[][] | select(.tag_name==$tag) ] | select(length==1) | .[0]
' "$scratch/list" >"$scratch/list-release" || refuse
project() {
  jq -ec --arg tag "$tag" '
    def integer: type=="number" and .>0 and .<=9007199254740991 and floor==.;
    select(.tag_name==$tag and .draft==true and .prerelease==false and (.id|integer))
    | select((.assets|type)=="array" and (.assets|length)==7)
    | {id,assets:(.assets | map(
      select((.name|type)=="string" and (.size|integer)
        and (.digest|type)=="string" and (.digest|test("^sha256:[a-f0-9]{64}$"))
        and (.id|integer) and .state=="uploaded")
      | {name,size,digest,id,state}) | sort_by(.name))}
    | select((.assets|length)==7 and ([.assets[].name]|unique|length)==7 and ([.assets[].id]|unique|length)==7)
  ' "$1"
}
project "$scratch/list-release" >"$scratch/list-projected" || refuse
jq -e --slurpfile local "$scratch/local" '(.assets|map({name,size,digest}))==$local[0]' "$scratch/list-projected" >/dev/null || refuse
id=$(jq -er .id "$scratch/list-projected") || refuse
phase=draft-readback
get draft "repos/$repo/releases/$id"
project "$scratch/draft" >"$scratch/draft-projected" || refuse
jq -e --slurpfile initial "$scratch/list-projected" '.==$initial[0]' "$scratch/draft-projected" >/dev/null || refuse
# The two readbacks are a bounded observation, not a publish lease. A later
# publisher must independently revalidate the source and draft/asset IDs.
phase=receipt
jq -nc --arg repo "$repo" --arg tag "$tag" --arg commit "$commit" --arg tree "$tree" \
  --arg workflow_blob "$workflow_blob" --arg workflow_ref "$GITHUB_WORKFLOW_REF" --arg tag_kind "$tag_kind" --arg tag_object "$tag_object" \
  --arg run "$run" --arg attempt "$attempt" --slurpfile draft "$scratch/draft-projected" \
  '{schema:"container-draft-custody.v1",repository:$repo,tag:$tag,commit:$commit,tree:$tree,workflow_blob:$workflow_blob,workflow_ref:$workflow_ref,tag_kind:$tag_kind,tag_object:$tag_object,run:$run,attempt:$attempt,draft_id:$draft[0].id,assets:$draft[0].assets}' >"$scratch/receipt.json"
[[ $(wc -c <"$scratch/receipt.json") -le 16384 ]] || refuse
mkdir -- "$receipt_dir" || refuse
# Exclusive creation; never overwrite an earlier success.
ln -- "$scratch/receipt.json" "$receipt_dir/receipt.json" || refuse
printf 'DRAFT_CUSTODY_OBSERVED_NO_PUBLICATION\n'
