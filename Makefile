APP := target/release/QuickEdit.app
BUNDLE_ID := app.quickedit.QuickEdit

.PHONY: build run

build:
	script/bundle

# A running instance would just be brought to the front, so quit it first (it saves
# everything on quit) and wait for it to exit.
run: build
	@osascript -e 'if application id "$(BUNDLE_ID)" is running then tell application id "$(BUNDLE_ID)" to quit'
	@for i in $$(seq 100); do pgrep -xq QuickEdit || break; sleep 0.1; done
	@! pgrep -xq QuickEdit || { echo "QuickEdit didn't quit" >&2; exit 1; }
	open $(APP)
