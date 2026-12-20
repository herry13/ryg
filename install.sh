#!/bin/sh
# Install ryg from the latest GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/herry13/ryg/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/herry13/ryg/main/install.sh | sh -s -- --system
#
# Installs to ~/.local/bin, or /usr/local/bin with --system (needs write access, e.g. sudo sh).
# Env: RYG_VERSION=v0.1.0 to pin a release, RYG_INSTALL_DIR=<dir> to choose the folder.
set -eu

REPO=herry13/ryg

err() {
    echo "ryg install: $*" >&2
    exit 1
}

# Everything lives in main() and runs on the last line, so a download cut short
# halfway cannot execute a partial script.
main() {
    dir=${RYG_INSTALL_DIR:-$HOME/.local/bin}
    for a in "$@"; do
        case $a in
            --system) dir=/usr/local/bin ;;
            *) err "unknown option: $a (only --system is supported)" ;;
        esac
    done

    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) target=aarch64-apple-darwin ;;
        Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
        *) err "no prebuilt binary for $(uname -s) $(uname -m). Build from source: cargo install --git https://github.com/$REPO" ;;
    esac

    command -v curl >/dev/null 2>&1 || err "curl is required"
    command -v tar >/dev/null 2>&1 || err "tar is required"
    if command -v sha256sum >/dev/null 2>&1; then
        sha="sha256sum"
    elif command -v shasum >/dev/null 2>&1; then
        sha="shasum -a 256"
    else
        err "sha256sum or shasum is required to verify the download"
    fi

    version=${RYG_VERSION:-}
    if [ -z "$version" ]; then
        # /releases/latest redirects to /releases/tag/<version>: no API call, no rate limit
        version=$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' \
            "https://github.com/$REPO/releases/latest") || err "could not reach GitHub"
        version=${version##*/}
    fi
    case $version in
        v[0-9]*) ;;
        *) err "could not determine the latest release (got '$version'). Set RYG_VERSION, e.g. v0.1.0" ;;
    esac

    mkdir -p "$dir" 2>/dev/null || true
    [ -d "$dir" ] && [ -w "$dir" ] || err "$dir is not writable. For a system install run: curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sudo sh -s -- --system"

    name=ryg-$version-$target
    base=https://github.com/$REPO/releases/download/$version
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp"

    echo "downloading ryg $version ($target)"
    curl -fsSL --proto '=https' --tlsv1.2 -O "$base/$name.tar.gz" -O "$base/SHA256SUMS" \
        || err "download failed: is there a release $version for $target?"

    # the checksum file is served from the same release, so this catches a corrupt or
    # truncated download, not a compromised release
    grep " $name.tar.gz\$" SHA256SUMS >want || err "$name.tar.gz is not listed in SHA256SUMS"
    # $sha is deliberately unquoted: it may be "shasum -a 256"
    # shellcheck disable=SC2086
    $sha -c want >/dev/null 2>&1 || err "checksum mismatch for $name.tar.gz, nothing installed"

    tar xzf "$name.tar.gz"
    install -m 755 "$name/ryg" "$dir/ryg"
    echo "installed ryg $version to $dir/ryg"
    # releases before 0.3.0 have no browser host
    if [ -f "$name/ryg-host" ]; then
        install -m 755 "$name/ryg-host" "$dir/ryg-host"
        echo "installed ryg-host to $dir/ryg-host"
    fi
    case ":$PATH:" in
        *":$dir:"*) ;;
        *) echo "note: $dir is not on your PATH" ;;
    esac
}

main "$@"
