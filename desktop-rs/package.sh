#!/bin/sh
# Stage a local native build. Never install a system policy or publish a package.
set -eu
cd "$(dirname "$0")"
os=$(uname -s)
arch=$(uname -m)
if [ "$os" = Darwin ]; then
    export MACOSX_DEPLOYMENT_TARGET=15.0
fi
cargo build --release --locked --bin shadow-notes
mkdir -p dist
binary=${CARGO_TARGET_DIR:-target}/release/shadow-notes
case "$os" in
    Darwin)
        app="dist/Shadow Notes.app"
        mkdir -p "$app/Contents/MacOS"
        install -m 755 "$binary" "$app/Contents/MacOS/shadow-notes"
        install -m 644 macos/Info.plist "$app/Contents/Info.plist"
        plutil -lint "$app/Contents/Info.plist"
        codesign --force --sign - "$app"
        codesign --verify --strict "$app"
        ditto -c -k --keepParent "$app" "dist/Shadow-Notes-macOS-$arch.zip"
        ;;
    Linux)
        root=dist/Shadow-Notes
        id=io.github.kaguramatsuri.shadownotes
        install -Dm755 "$binary" "$root/usr/bin/shadow-notes"
        install -Dm644 "linux/$id.policy" "$root/usr/share/polkit-1/actions/$id.policy"
        install -Dm644 "linux/$id.desktop" "$root/usr/share/applications/$id.desktop"
        tar -C dist -czf "dist/Shadow-Notes-Linux-$arch.tar.gz" Shadow-Notes
        ;;
    MINGW*|MSYS*)
        cp "$binary.exe" "dist/shadow-notes.exe"
        ;;
esac
