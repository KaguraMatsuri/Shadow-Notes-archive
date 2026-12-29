#!/bin/sh
# Stage a local native build. Never install a system policy or publish a package.
set -eu
cd "$(dirname "$0")"
os=$(uname -s)
arch=$(uname -m)
if [ "$os" = Darwin ]; then
    test "$arch" = arm64
    export MACOSX_DEPLOYMENT_TARGET=15.0
fi
cargo build --release --locked --bin shadow-notes
mkdir -p dist
binary=${CARGO_TARGET_DIR:-target}/release/shadow-notes
case "$os" in
    Darwin)
        stage=$(mktemp -d dist/.shadow-package.XXXXXXXX)
        trap 'rm -r "$stage"' EXIT
        app="$stage/Shadow Notes.app"
        archive="Shadow-Notes-macOS-$arch.zip"
        mkdir -p "$app/Contents/MacOS"
        install -m 755 "$binary" "$app/Contents/MacOS/shadow-notes"
        install -m 644 macos/Info.plist "$app/Contents/Info.plist"
        plutil -lint "$app/Contents/Info.plist"
        minimum=$(plutil -extract LSMinimumSystemVersion raw "$app/Contents/Info.plist")
        test "$minimum" = "$MACOSX_DEPLOYMENT_TARGET"
        test "$(lipo -archs "$app/Contents/MacOS/shadow-notes")" = arm64
        test "$(xcrun vtool -show-build "$binary" | awk '$1 == "minos" { print $2 }')" = "$minimum"
        codesign --force --options runtime --sign - "$app"
        codesign -dvv "$app" 2>&1 | grep -Eq 'flags=.*[(,]runtime[,)]'
        codesign --verify --strict "$app"
        ditto -c -k --keepParent "$app" "$stage/$archive"
        ditto -x -k "$stage/$archive" "$stage/check"
        check="$stage/check/Shadow Notes.app"
        codesign --verify --strict "$check"
        cmp "$app/Contents/Info.plist" "$check/Contents/Info.plist"
        cmp "$app/Contents/MacOS/shadow-notes" "$check/Contents/MacOS/shadow-notes"
        ditto "$app" "dist/Shadow Notes.app"
        codesign --verify --strict "dist/Shadow Notes.app"
        cmp "$check/Contents/MacOS/shadow-notes" "dist/Shadow Notes.app/Contents/MacOS/shadow-notes"
        mv -f "$stage/$archive" "dist/$archive"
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
