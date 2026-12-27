# 3. Set the system proxy through a proxy file

Status: accepted

## Context

A proxy setting that points at a program that no longer runs takes away the internet. Every tool puts the setting back at the end, and none can do that after signal 9 or a power cut.

## Decision

The system is given the address of an automatic configuration file that this program serves. The file says to use the proxy and otherwise to go direct. When nothing answers at the address, the systems go direct by themselves. On top of that a second process puts the old setting back as soon as the first one ends, and the next start does it when both were ended.

## Consequences

Programs that read only the fixed proxy setting and not the file are not seen this way. They are started with `sayswhat run`. A setting that was there before is kept and put back only when ours is still in place, so a change by the user in between wins.
