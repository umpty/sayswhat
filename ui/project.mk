.PHONY: core

core:
	cd .. && cargo build --locked --package sayswhat-core --example page

test: core
