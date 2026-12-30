# credential-broker

Notes for agents working in this repo.

## Platforms

The suite targets Linux, Windows and macOS; `platforms` in
`artwork/hero/suite.toml` lists where this app builds today, and the pre-push
hook holds it to that list (there is no CI).

- Turn the hook on once per clone: `git config core.hooksPath .githooks`.
  Before a push it runs `go vet` with `GOOS` set for every platform listed.
  A failure there is a broken build on that platform: fix it, don't push
  past it with `--no-verify`.
- Code for one platform goes in a file with a build constraint
  (`_linux.go`, `//go:build windows`).
- A test that needs something one platform has (broker-board, Unix socket
  behavior, a POSIX shell, a path layout) skips elsewhere with
  `runtime.GOOS`.

## The installed copy

This desk runs the released package, `lamproom-credential-broker-bin` from
[Lamproom/pkgbuilds](https://github.com/Lamproom/pkgbuilds), in `/usr/bin`.
Tag with the release notes, then release, which tests, builds, publishes,
updates pkgbuilds and installs here:

```sh
git tag -a vX.Y.Z
scripts/release.sh vX.Y.Z
```

`broker bar` moves to the new version by itself, and the panel's server
exits once the panel has been hidden for a while. Never restart `broker
grantd`: it holds the live grants.

Never copy a build into `~/.local/bin`: a shell would find that one and the
bar the other. Test a build from a directory of its own.
