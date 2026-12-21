# Changelog

## Unreleased

### Added

- faithful od port — -t specs, LCM blocks, dup suppression, -S strings; real integration tests (2026-12-15, `a7383ba`)
- implement od with GNU-faithful formats (-t types, -A radix, -j/-N/-w/-v, z strings, shortest-repr floats) (2026-12-11, `661cd7a`)

### Fixed

- match GNU getopt_long diagnostics for =arg option forms (2026-12-20, `59d060c`)
- locale-conditional translation-bugs line in --help (2026-12-15, `42dc6eb`)
- gnulib quotef for file diagnostics (2026-12-15, `5c34468`)
- -N limit bounds dump-phase reads; files beyond budget never opened (2026-12-15, `c29b38a`)
