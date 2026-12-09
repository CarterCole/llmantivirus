#!/bin/sh
# Build the release archives for every platform into dist/release.
#
#   packaging/build.sh <version>          e.g. packaging/build.sh v0.1.0
#
# Runs on macOS: the macOS binaries use Apple frameworks through cgo (the
# menu-bar icon, the keychain, Touch ID), so they need the Xcode command line
# tools. The Linux and Windows binaries are pure Go and cross-compile.
set -eu

if [ $# -ne 1 ]; then
	sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
fi
version=${1#v}
out=dist/release
rm -rf dist
mkdir -p "$out"
ldflags="-s -w -X main.Version=$version"
# Go itself needs macOS 13 or newer.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

build() { # os arch
	name=llmantivirus-$version-$1-$2
	dir=dist/$name
	mkdir -p "$dir"
	exe=llmantivirus
	[ "$1" = windows ] && exe=llmantivirus.exe
	if [ "$1" = darwin ]; then
		arch=arm64
		[ "$2" = amd64 ] && arch=x86_64
		CGO_ENABLED=1 CC="clang -arch $arch" GOOS=darwin GOARCH=$2 \
			go build -trimpath -ldflags "$ldflags" -o "$dir/$exe" ./cmd/llmantivirus
		# Ad-hoc signature with a stable identifier (the Go linker uses
		# "a.out"). A Developer ID signature would go here.
		codesign --force --sign - --identifier com.cartertech.llmantivirus "$dir/$exe"
	else
		CGO_ENABLED=0 GOOS=$1 GOARCH=$2 \
			go build -trimpath -ldflags "$ldflags" -o "$dir/$exe" ./cmd/llmantivirus
	fi
	cp README.md config.example.toml "$dir/"
	if [ "$1" = windows ]; then
		(cd "$dir" && zip -q -X "../release/$name.zip" ./*)
	else
		tar -C "$dir" -czf "$out/$name.tar.gz" .
	fi
	echo "built $out/$name"
}

build darwin arm64
build darwin amd64
build linux amd64
build linux arm64
build windows amd64
build windows arm64

(cd "$out" && shasum -a 256 ./*.tar.gz ./*.zip | sed 's# \./# #' > checksums.txt)
cat "$out/checksums.txt"
