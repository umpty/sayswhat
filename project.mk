UNCOVERED := crates.sayswhat-window.src..*\.rs$$|crates.sayswhat-core.src.(system|trust)\.rs$$|crates.sayswhat-core.examples..*\.rs$$
VERSION ?= 0.1.0
SYSTEM := $(shell uname -s)
ARCH := $(shell uname -m)
INNO ?= C:/Program Files (x86)/Inno Setup 6/ISCC.exe

.PHONY: page bundle bundle-macos bundle-linux bundle-windows

page: ui/dist/index.html

ui/dist/index.html: ui/index.html ui/package-lock.json $(shell find ui/src -type f)
	cd ui && npm ci && npx --no -- vite build

lint test build: page

bundle: page notices
	mkdir -p dist
	case "$(SYSTEM)" in Darwin) $(MAKE) bundle-macos ;; Linux) $(MAKE) bundle-linux ;; *) $(MAKE) bundle-windows ;; esac

bundle-macos: contents := target/bundle/sayswhat.app/Contents
bundle-macos:
	for target in aarch64-apple-darwin x86_64-apple-darwin; do rustup target add $$target && cargo build --release --locked --package sayswhat --package sayswhat-window --target $$target || exit 1; done
	rm -rf target/bundle
	mkdir -p "$(contents)/MacOS" "$(contents)/Resources"
	for program in sayswhat sayswhat-window; do lipo -create -output "$(contents)/MacOS/$$program" target/{aarch64,x86_64}-apple-darwin/release/$$program || exit 1; done
	cp packaging/Info.plist "$(contents)/Info.plist"
	cp packaging/icon.icns LICENSE NOTICES "$(contents)/Resources/"
	plutil -replace CFBundleShortVersionString -string "$(VERSION)" "$(contents)/Info.plist"
	plutil -replace CFBundleVersion -string "$(VERSION)" "$(contents)/Info.plist"
	plutil -lint "$(contents)/Info.plist"
	codesign --force --options runtime --sign - "$(contents)/MacOS/sayswhat"
	codesign --force --options runtime --sign - target/bundle/sayswhat.app
	codesign --verify --strict target/bundle/sayswhat.app
	ln -s /Applications target/bundle/Applications
	hdiutil create -quiet -ov -volname sayswhat -srcfolder target/bundle -format ULFO "dist/sayswhat-window-v$(VERSION)-macos.dmg"

bundle-linux: name := sayswhat-window-v$(VERSION)-linux-$(ARCH)
bundle-linux: package := target/bundle/package
bundle-linux:
	cargo build --release --locked --package sayswhat --package sayswhat-window
	rm -rf target/bundle
	install -D -m 755 target/release/sayswhat "$(package)/usr/bin/sayswhat"
	install -D -m 755 target/release/sayswhat-window "$(package)/usr/bin/sayswhat-window"
	install -D -m 644 packaging/io.github.umpty.sayswhat.desktop "$(package)/usr/share/applications/io.github.umpty.sayswhat.desktop"
	install -D -m 644 packaging/icon.png "$(package)/usr/share/icons/hicolor/512x512/apps/io.github.umpty.sayswhat.png"
	install -D -m 644 LICENSE "$(package)/usr/share/doc/sayswhat-window/copyright"
	install -D -m 644 NOTICES "$(package)/usr/share/doc/sayswhat-window/NOTICES"
	mkdir -p "target/bundle/$(name)"
	cp -R "$(package)/usr/." "target/bundle/$(name)"
	tar -C target/bundle -czf "dist/$(name).tar.gz" "$(name)"
	mkdir "$(package)/DEBIAN"
	sed -e "s/@version@/$(VERSION)/" -e "s/@architecture@/$$(dpkg --print-architecture)/" packaging/control > "$(package)/DEBIAN/control"
	dpkg-deb --root-owner-group --build "$(package)" "dist/$(name).deb"

bundle-windows:
	for target in x86_64-pc-windows-msvc aarch64-pc-windows-msvc; do rustup target add $$target && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --package sayswhat --package sayswhat-window --target $$target || exit 1; done
	for pair in x86_64=x64compatible aarch64=arm64; do arch=$${pair%=*}; MSYS_NO_PATHCONV=1 "$(INNO)" /Qp "/DVERSION=$(VERSION)" "/DARCH=$${pair#*=}" "/DTARGET=$$arch-pc-windows-msvc" "/DRESULT=sayswhat-window-v$(VERSION)-windows-$$arch" packaging/installer.iss || exit 1; done
