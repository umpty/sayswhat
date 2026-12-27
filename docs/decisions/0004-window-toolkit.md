# 4. Make the window with wry and tao

Status: accepted

## Context

The window shows a page in the web view of the system. Tauri does that and brings a command line tool, a configuration format, plugins and an updater.

## Decision

The window uses `wry` and `tao`, the two libraries under Tauri, with `muda` for the menu and `rfd` for file dialogs. The page talks to the core through one address of its own that only the page can reach. There is no server for the window.

## Consequences

Fewer dependencies and no second build tool. The packages are made with the tools of each system in `project.mk`. All licenses are on the allow list, and WebKitGTK is linked dynamically.
