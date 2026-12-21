#!/bin/sh
# Record which distribution package provides every shared library the given
# binaries load, and require that package's copyright file in the image.
#
#   runtime_package_notices.sh DOC_DIR BINARY...
#
# Writes DOC_DIR/RUNTIME_PACKAGES.txt with one "library package" line per
# shared library and fails when a library has no owning package or the
# package's /usr/share/doc/<package>/copyright is missing or empty. The
# release images link libc, libgcc, libstdc++ and OpenSSL dynamically from the
# base image; their license texts are those copyright files.
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: $0 DOC_DIR BINARY..." >&2
    exit 2
fi
doc_dir=$1
shift

owner() {
    # dpkg records a library under /usr or under the merged / path. A path
    # that dpkg diverts (on a merged-/usr system libc6 diverts the /lib64
    # loader path) is reported as "diversion by PACKAGE from/to: PATH" lines,
    # which name no owner; skip them and try the next candidate path. The
    # resolved target is tried in both forms as well.
    resolved=$(readlink -f "$1") || resolved=""
    for candidate in "$1" "/usr$1" "${1#/usr}" "$resolved" "${resolved#/usr}"; do
        [ -n "$candidate" ] || continue
        found=$(dpkg -S "$candidate" 2>/dev/null | grep -v -e '^diversion by ' -e '^local diversion ' \
            | head -n 1 | cut -d: -f1) || true
        if [ -n "$found" ]; then
            echo "$found"
            return 0
        fi
    done
    return 1
}

libs=""
for binary in "$@"; do
    if [ ! -x "$binary" ]; then
        echo "$binary is not an executable" >&2
        exit 1
    fi
    resolved=$(ldd "$binary")
    if echo "$resolved" | grep -q "not found"; then
        echo "$binary has an unresolved shared library:" >&2
        echo "$resolved" >&2
        exit 1
    fi
    libs="$libs
$(echo "$resolved" | awk '/=>/ { print $3 } !/=>/ && $1 ~ /^\// { print $1 }')"
done

status=0
lines=""
for lib in $(echo "$libs" | sort -u); do
    if ! package=$(owner "$lib"); then
        echo "no package owns $lib" >&2
        status=1
        continue
    fi
    if [ ! -s "/usr/share/doc/$package/copyright" ]; then
        echo "$package (for $lib) has no /usr/share/doc/$package/copyright" >&2
        status=1
        continue
    fi
    lines="$lines
$lib $package"
done
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
echo "$lines" | awk 'NF' | sort -u > "$doc_dir/RUNTIME_PACKAGES.txt"
echo "runtime packages:"
cat "$doc_dir/RUNTIME_PACKAGES.txt"
