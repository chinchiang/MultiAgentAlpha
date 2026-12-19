#!/usr/bin/env bash
# Build the same trusted Git tree twice in independent directories with pinned build dependencies.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tree=$(git rev-parse --verify "${1:-HEAD}^{tree}")
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export SOURCE_DATE_EPOCH=1704067200 PYTHONHASHSEED=0 PIP_DISABLE_PIP_VERSION_CHECK=1
git archive --format=tar "$tree" > "$dir/source.tar"
for run in one two; do
    base="$dir/$run"
    mkdir -p "$base/src"
    tar -xf "$dir/source.tar" -C "$base/src"
    "${PYTHON:-python3}" -m venv "$base/env"
    python_bin="$base/env/bin/python"
    for lock in pip build; do
        "$python_bin" -m pip install --quiet --require-hashes --only-binary=:all: -r "$base/src/tools/$lock-requirements.txt"
    done
    "$python_bin" -m pip wheel --no-build-isolation --no-index --no-deps --quiet -w "$base/dist" "$base/src"
done
cmp "$dir/one/dist/"*.whl "$dir/two/dist/"*.whl
sha256sum "$dir/"*/dist/*.whl
