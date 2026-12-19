#!/usr/bin/env bash
# Install as /opt/mara/promote on the protected, single-use Linux runner. See docs/phase5e.md.
set -euo pipefail
umask 077
[[ $# == 2 && $1 =~ ^[a-f0-9]{40}$ && $1 == "${GITHUB_SHA:?}" ]] || exit 1
[[ $2 == "${RUNNER_TEMP:?}/review" && -d $2 && ! -L $2 ]] || exit 1

platform() {
    timeout --kill-after=15s 300s "/usr/local/libexec/mara-platform" "$@"
}

previous=$(platform current) || exit 1
[[ $previous =~ ^[a-f0-9]{64}$ ]] || exit 1
candidate=$(platform prepare "$1" "$2" "$previous") || exit 1
[[ $candidate =~ ^[a-f0-9]{64}$ && $candidate != "$previous" ]] || exit 1
platform probe "$candidate" || exit 1

recover_release() {
    trap '' INT TERM HUP
    if platform restore "$candidate" "$previous" && platform health "$previous"; then
        echo 'Release failed. Previous release verified.' >&2
        exit 1
    fi
    echo 'Recovery unverified. Requesting traffic hold.' >&2
    platform hold "$candidate" "$previous" || exit 3
    exit 2
}

trap recover_release INT TERM HUP
platform activate "$previous" "$candidate" || recover_release
platform health "$candidate" || recover_release
trap - INT TERM HUP
