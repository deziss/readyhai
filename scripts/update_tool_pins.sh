#!/usr/bin/env bash
# Drift check for tools.lock.toml.
#
# Every tool image is pinned by tag + digest. A digest pin is only trustworthy if we can say what
# the registry says TODAY: this script re-resolves each pinned tag's manifest digest and compares.
#
#   OK      pinned digest still matches the tag, and no newer version tag exists
#   DRIFT   the tag moved: the registry now serves a digest we did not sign off on  -> exit 1
#   GONE    the pinned tag no longer exists in the registry                        -> exit 1
#   ERR     registry unreachable / unexpected answer (network is not assumed)      -> exit 1
#   STALE   pinned digest is intact but newer version tags exist                   -> exit 0
#   SKIP    intentionally unpinned (built locally, no registry digest)              -> exit 0
#
# Exit codes: 0 = nothing to act on, 1 = DRIFT/GONE/ERR present, 3 = the lock file itself is
# malformed (bad digest shape), 2 = usage error.
#
# All registry I/O goes through curl on purpose: python-urllib behind this machine's proxy gets
# 401 / empty bodies against Docker Hub and ghcr; curl does not. python3 is used only to read TOML
# and to compare versions, never to talk to a network.
#
# Usage: scripts/update_tool_pins.sh [--file tools.lock.toml] [--offline] [--update]
#   --offline  no registry calls; only validates that every digest is a sha256 digest
#   --update   rewrite digests in the lock file for DRIFT, and move tag+version+digest to the
#              newest version tag for STALE. With --update, drift/stale rows are FIXED and no
#              longer fail the run; GONE and ERR still do. Review the diff: pinning is
#              trust-on-first-use.
set -euo pipefail

FILE="tools.lock.toml"
OFFLINE=0
UPDATE=0
TAG_PAGES=4 # Docker Hub pages of 100 tags to consider when looking for newer versions

die() {
  echo "update_tool_pins: $*" >&2
  exit 2
}
while [ $# -gt 0 ]; do
  case "$1" in
    --file)
      [ $# -ge 2 ] || die "--file needs a path"
      FILE="$2"
      shift 2
      ;;
    --offline) OFFLINE=1; shift ;;
    --update) UPDATE=1; shift ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -f "$FILE" ] || die "no such file: $FILE"

# ---- read the lock file ----------------------------------------------------------------------
# One row per tool: name \t image \t digest \t version. tomllib fails loudly on malformed TOML.
ROWS=$(python3 - "$FILE" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as fh:
    doc = tomllib.load(fh)
for name, entry in sorted((doc.get("tools") or {}).items()):
    print("\x1f".join([name, str(entry.get("image", "")), str(entry.get("digest", "")), str(entry.get("version", ""))]))
PY
) || die "could not parse $FILE"

# ---- registry helpers ------------------------------------------------------------------------
# A first path segment with a dot, a colon, or "localhost" is a registry host; anything else is a
# Docker Hub repository. Returns "host<TAB>repo".
split_image() {
  local image="$1" first host repo
  first="${image%%/*}"
  if [[ "$first" == *"."* || "$first" == *":"* || "$first" == "localhost" ]]; then
    host="$first"
    repo="${image#*/}"
  else
    host="docker.io"
    repo="$image"
  fi
  printf '%s\t%s' "$host" "$repo"
}

registry_host_of() {
  case "$1" in
    ghcr.io) echo "ghcr.io" ;;
    mcr.microsoft.com) echo "mcr.microsoft.com" ;;
    *) echo "registry-1.docker.io" ;;
  esac
}
auth_host_of() {
  case "$1" in
    ghcr.io) echo "https://ghcr.io/token" ;;
    mcr.microsoft.com) echo "https://mcr.microsoft.com/v2/token" ;;
    *) echo "https://auth.docker.io/token" ;;
  esac
}

pull_token() { # $1 = auth url, $2 = repository
  local scope="repository:$2:pull"
  curl -fsS --max-time 25 "$1?service=registry.docker.io&scope=$scope" 2>/dev/null |
    python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("token",""))
except Exception: print("")' || true
}

# Digest of a tag as the registry serves it now: the docker-content-digest header of a HEAD
# manifest request that accepts index media types, so multi-arch tags report the index digest
# (the same value recorded in the lock file).
tag_digest() { # $1 = registry host, $2 = repo, $3 = tag  -> prints digest, "GONE", or nothing
  local reg="$1" repo="$2" tag="$3" tok=""
  case "$reg" in
    registry-1.docker.io|ghcr.io) tok="$(pull_token "$(auth_host_of "$reg")" "$repo")" ;;
  esac
  local -a hdr=(-sS --max-time 30 -o /dev/null -D -)
  [ -n "$tok" ] && hdr+=(-H "Authorization: Bearer $tok")
  local out code
  out=$(curl "${hdr[@]}" \
    -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
    -w 'HTTPCODE:%{http_code}\n' \
    "https://$reg/v2/$repo/manifests/$tag" 2>/dev/null) || { echo ""; return 0; }
  code=$(printf '%s' "$out" | tr -d '\r' | sed -n 's/^HTTPCODE://p' | tail -1)
  case "$code" in
    404) echo "GONE"; return 0 ;;
  esac
  case "$code" in
    401 | 403) echo ""; return 0 ;;
  esac
  printf '%s' "$out" | tr -d '\r' |
    awk 'tolower($1)=="docker-content-digest:" {v=$2} END {if (v) print v}' || true
}

# Version tags the registry offers; only used to spot STALE rows.
list_tags() { # $1 = registry host, $2 = repo
  local reg="$1" repo="$2" page=1 body more
  if [ "$reg" = "registry-1.docker.io" ]; then
    while [ "$page" -le "$TAG_PAGES" ]; do
      body=$(curl -fsS --max-time 25 "https://hub.docker.com/v2/repositories/$repo/tags?page_size=100&page=$page" 2>/dev/null) || break
      printf '%s' "$body" | python3 -c 'import json,sys
try:
    for t in json.load(sys.stdin).get("results",[]): print(t.get("name",""))
except Exception: pass'
      more=$(printf '%s' "$body" | python3 -c 'import json,sys
try: print("1" if json.load(sys.stdin).get("next") else "")
except Exception: print("")')
      [ -n "$more" ] || break
      page=$((page + 1))
    done
  else
    local tok
    tok="$(pull_token "$(auth_host_of "$reg")" "$repo")"
    local -a hdr=(-fsS --max-time 25)
    [ -n "$tok" ] && hdr+=(-H "Authorization: Bearer $tok")
    curl "${hdr[@]}" "https://$reg/v2/$repo/tags/list" 2>/dev/null |
      python3 -c 'import json,sys
try:
    for t in json.load(sys.stdin).get("tags") or []: print(t)
except Exception: pass' || true
  fi
}

semver_cmp() { # prints "<", ">", "=" or "?" (one dotted numeric version vs another)
  python3 - "$1" "$2" <<'PY'
import re, sys
def key(v):
    m = re.match(r"^v?(\d+(?:\.\d+){0,3})", (v or "").strip())
    if not m: return None
    parts = [int(p) for p in m.group(1).split(".")]
    while len(parts) < 4: parts.append(0)
    return parts
a, b = key(sys.argv[1]), key(sys.argv[2])
print("?" if a is None or b is None else ("<" if a < b else (">" if a > b else "=")))
PY
}

rewrite() { # $1 = tool name, $2 = new tag ("" keep), $3 = new digest ("" keep), $4 = new version ("" keep)
  local name="$1" tag="$2" digest="$3" version="$4"
  python3 - "$FILE" "$name" "$tag" "$digest" "$version" <<'PY'
import re, sys
path, name, tag, digest, version = sys.argv[1:6]
text = open(path, encoding="utf-8").read()
block = re.compile(r"(\[tools\." + re.escape(name) + r"\]\n(?:[^\n]*\n)*?)(?=\n?\[tools\.|\Z)")
m = block.search(text)
if not m:
    sys.exit(f"tool block not found: {name}")
body = m.group(1)
if tag:
    body = re.sub(r'(image = "[^"]*:)[^"]*(")', lambda mm: mm.group(1) + tag + mm.group(2), body, count=1)
if digest:
    body = re.sub(r'digest = "[^"]*"', f'digest = "{digest}"', body, count=1)
if version:
    body = re.sub(r'version = "[^"]*"', f'version = "{version}"', body, count=1)
open(path, "w", encoding="utf-8").write(text[:m.start(1)] + body + text[m.end(1):])
PY
}

# ---- main loop -------------------------------------------------------------------------------
# Row values are separated by US (0x1f): tab would silently collapse empty fields under `read`.
n_ok=0 n_drift=0 n_stale=0 n_gone=0 n_err=0 n_skip=0 bad_digest=0
while IFS=$'\x1f' read -r name image digest version; do
  [ -n "$name" ] || continue
  if [ -z "$digest" ]; then
    printf '%-14s SKIP  %s (intentionally unpinned)\n' "$name" "$image"
    n_skip=$((n_skip + 1))
    continue
  fi
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "$name BADDIGEST pinned value is not a sha256 digest: $digest" >&2
    bad_digest=$((bad_digest + 1))
    continue
  fi
  if [ "$OFFLINE" -eq 1 ]; then
    continue
  fi
  # Peel the tag off the LAST path segment only: a registry host may carry its own :port.
  last_seg="${image##*/}"
  case "$last_seg" in
    *:*)
      tag="${last_seg##*:}"
      base="${image%:*}"
      ;;
    *)
      tag="latest"
      base="$image"
      ;;
  esac
  IFS=$'\t' read -r host repo <<<"$(split_image "$base")"
  reg="$(registry_host_of "$host")"
  live="$(tag_digest "$reg" "$repo" "$tag")"
  if [ "$live" = "GONE" ]; then
    printf '%-14s GONE  %-55s tag %s no longer exists in the registry\n' "$name" "$image" "$tag"
    n_gone=$((n_gone + 1))
    continue
  fi
  if [ -z "$live" ]; then
    printf '%-14s ERR   %-55s registry gave no digest for tag %s\n' "$name" "$image" "$tag"
    n_err=$((n_err + 1))
    continue
  fi
  if [ "$live" != "$digest" ]; then
    printf '%-14s DRIFT %-55s tag now serves %s\n' "$name" "$image" "$live"
    n_drift=$((n_drift + 1))
    [ "$UPDATE" -eq 1 ] && rewrite "$name" "" "$live" ""
    continue
  fi
  newest=""
  while read -r t; do
    [ -n "$t" ] || continue
    case "$t" in
      *.*) ;;                             # a version tag needs at least one dot
      *) continue ;;
    esac
    case "$t" in
      latest | stable | edge | *_latest | *-* | *:*) continue ;;
    esac
    c="$(semver_cmp "$t" "${version:-$tag}")"
    [ "$c" = ">" ] && newest="$t"
  done < <(list_tags "$reg" "$repo")
  if [ -n "$newest" ]; then
    printf '%-14s STALE %-55s newer tag available: %s (pinned %s)\n' "$name" "$image" "$newest" "${version:-$tag}"
    n_stale=$((n_stale + 1))
    if [ "$UPDATE" -eq 1 ]; then
      d="$(tag_digest "$reg" "$repo" "$newest")"
      if [ -n "$d" ]; then
        rewrite "$name" "$newest" "$d" "$newest"
        echo "               updated $name -> $newest @ $d"
      else
        echo "               could not resolve $newest, left $name alone" >&2
        n_err=$((n_err + 1))
      fi
    fi
    continue
  fi
  printf '%-14s OK    %-55s %s\n' "$name" "$image" "$digest"
  n_ok=$((n_ok + 1))
done <<<"$ROWS"

if [ "$bad_digest" -gt 0 ]; then
  echo "digest shape check failed: $bad_digest malformed digest value(s)" >&2
  exit 3
fi
echo "checked: ok=$n_ok stale=$n_stale drift=$n_drift err=$n_err skip=$n_skip"
if [ "$OFFLINE" -eq 1 ]; then
  echo "offline mode: digests shape-checked only, registry not contacted"
  exit 0
fi
if [ "$UPDATE" -eq 1 ]; then
  [ "$((n_gone + n_err))" -eq 0 ] || exit 1
else
  [ "$((n_drift + n_gone + n_err))" -eq 0 ] || exit 1
fi
exit 0
