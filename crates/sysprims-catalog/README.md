# sysprims-catalog

Process reference data for [sysprims](https://github.com/3leaps/sysprims):
signals, exit codes and the BSD `sysexits.h` directional mappings, as generated
`'static` tables.

- Generated from the pinned 3leaps crucible `contract: process-catalog/v0`
  export (`sysprims_catalog::SOURCE` records repository, tag, commit and
  manifest digest). Tables are committed; consumers never parse YAML or JSON
  at build or run time.
- No dependencies, `#![no_std]` (uses `alloc` for `match_signal_names`), and
  `#![forbid(unsafe_code)]`. No handler installation, threads, I/O or process
  control. Sending and receiving signals live in `sysprims-signal`.
- Signal numbers resolve against an explicit `Platform` (`SIGUSR1` is 10 on
  Linux, 30 on Darwin and FreeBSD). Windows has no POSIX numbers.
- Observed termination, the lossy `128 + N` shell presentation, and
  application exit profiles stay separate concepts.

```rust
use sysprims_catalog::{resolve_signal_name, Platform};

let term = resolve_signal_name(" sigterm ").unwrap();
assert_eq!(term.number(Platform::Linux), Some(15));
assert_eq!(sysprims_catalog::exit_codes::EXIT_SIGNAL_TERM, 143);
```

The pure-Go twin is the `github.com/3leaps/sysprims/catalog` package. Both
pass the crucible conformance vectors.

License: MIT OR Apache-2.0.
