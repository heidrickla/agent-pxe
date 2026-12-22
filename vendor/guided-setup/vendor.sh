#!/bin/sh
# Keeps the copy of this crate that an application carries exactly as one commit has it.
#   vendor.sh check                     run from the copy: fails if a file was changed, added or lost
#   vendor.sh update <clone> [<commit>] run from the copy: makes it that commit of the clone
#   vendor.sh copy <directory> [<commit>] run from the clone: makes the first copy
set -eu
LC_ALL=C
export LC_ALL
here=$(cd "$(dirname "$0")" && pwd)

files() {
    (cd "$1" && find . ! -type d ! -path ./SHA256SUMS | sort)
}

check() {
    [ -f "$1/SHA256SUMS" ] || { echo "$1 is not a vendored copy" >&2; exit 1; }
    if ! (cd "$1" && sha256sum --check --quiet --strict SHA256SUMS) ||
        [ "$(cut -c67- "$1/SHA256SUMS")" != "$(files "$1")" ]; then
        echo "$1 is not the commit it names; change guided-setup itself, then run vendor.sh update" >&2
        exit 1
    fi
}

copy() {
    clone=$1 to=$2
    commit=$(git -C "$clone" rev-parse --verify "$3^{commit}")
    new=$(mktemp -d "$to.XXXXXX")
    trap 'rm -rf "$new"' EXIT
    # The licence goes along; the lock file, tests and CI are of no use to an application.
    git -C "$clone" archive "$commit" Cargo.toml LICENSE README.md src vendor.sh | tar -x -C "$new"
    echo "$commit" > "$new/COMMIT"
    (cd "$new" && files . | xargs -d '\n' sha256sum > SHA256SUMS)
    chmod 755 "$new"
    rm -rf "$to"
    mv "$new" "$to"
    echo "$to is guided-setup $commit"
}

case "${1-}" in
    check) check "$here" ;;
    update) check "$here"; copy "$2" "$here" "${3-HEAD}" ;;
    copy) [ ! -e "$2" ] || { echo "$2 exists; run its own vendor.sh update" >&2; exit 1; }
        copy "$here" "$2" "${3-HEAD}" ;;
    *) sed -n '2,5s/^# *//p' "$0" >&2; exit 2 ;;
esac
