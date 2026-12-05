UNAME := $(shell uname -s)
APP_ID := app.quickedit.QuickEdit

.PHONY: build run install

ifeq ($(UNAME),Darwin)
APP := target/release/QuickEdit.app
APP_DIR ?= $(HOME)/Applications

build:
	script/bundle

# A running instance would just be brought to the front, so quit it first (it saves
# everything on quit) and wait for it to exit.
run: build
	@osascript -e 'if application id "$(APP_ID)" is running then tell application id "$(APP_ID)" to quit'
	@for i in $$(seq 100); do pgrep -xq QuickEdit || break; sleep 0.1; done
	@! pgrep -xq QuickEdit || { echo "QuickEdit didn't quit" >&2; exit 1; }
	open $(APP)

install: build
	@mkdir -p "$(APP_DIR)"
	rm -rf "$(APP_DIR)/QuickEdit.app"
	ditto $(APP) "$(APP_DIR)/QuickEdit.app"
else
BIN := target/release/quick-edit
PREFIX ?= $(HOME)/.local

build:
	cargo build --release

run: build
	@pkill -x quick-edit 2>/dev/null || true
	@for i in $$(seq 100); do pgrep -x quick-edit >/dev/null || break; sleep 0.1; done
	@! pgrep -x quick-edit >/dev/null || { echo "QuickEdit didn't quit" >&2; exit 1; }
	nohup $(BIN) >/dev/null 2>&1 &

install: build
	install -Dm755 $(BIN) $(PREFIX)/bin/quick-edit
	install -Dm644 assets/icon/AppIcon.svg $(PREFIX)/share/icons/hicolor/scalable/apps/$(APP_ID).svg
	@mkdir -p $(PREFIX)/share/applications
	@printf '%s\n' \
		'[Desktop Entry]' \
		'Type=Application' \
		'Name=QuickEdit' \
		'Comment=Minimal native tabbed text editor' \
		'Exec=$(PREFIX)/bin/quick-edit' \
		'Icon=$(APP_ID)' \
		'Categories=Utility;TextEditor;' \
		'StartupWMClass=$(APP_ID)' \
		> $(PREFIX)/share/applications/$(APP_ID).desktop
endif
