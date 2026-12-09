#!/bin/sh
# Print the Scoop manifest for a release.
#
#   packaging/scoop/manifest.sh <version> <download url> <dir with the archives>
#
# The archives are the ones packaging/build.sh makes.
set -eu

if [ $# -ne 3 ]; then
	sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
fi
version=${1#v} url=$2 dir=$3
repo=${LLMANTIVIRUS_REPO:-CarterCole/llmantivirus}

sha() {
	f="$dir/llmantivirus-$version-$1.zip"
	[ -f "$f" ] || { echo "missing $f" >&2; exit 1; }
	shasum -a 256 "$f" | cut -d' ' -f1
}
amd64=$(sha windows-amd64)
arm64=$(sha windows-arm64)

cat <<JSON
{
    "version": "$version",
    "description": "Antivirus and threat monitor that uses an LLM to judge what it finds",
    "homepage": "https://github.com/$repo",
    "architecture": {
        "64bit": {
            "url": "$url/llmantivirus-$version-windows-amd64.zip",
            "hash": "$amd64"
        },
        "arm64": {
            "url": "$url/llmantivirus-$version-windows-arm64.zip",
            "hash": "$arm64"
        }
    },
    "bin": "llmantivirus.exe",
    "notes": [
        "Check the setup with: llmantivirus doctor",
        "Start the monitor at every login with: llmantivirus install-agent"
    ],
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/$repo/releases/download/v\$version/llmantivirus-\$version-windows-amd64.zip"
            },
            "arm64": {
                "url": "https://github.com/$repo/releases/download/v\$version/llmantivirus-\$version-windows-arm64.zip"
            }
        },
        "hash": {
            "url": "\$baseurl/checksums.txt"
        }
    }
}
JSON
