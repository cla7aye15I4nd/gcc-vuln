# GCC 14.2.0 (Debian 14.2.0-19) — arbitrary command execution, n-day research

Target: `gcc (Debian 14.2.0-19) 14.2.0` (Debian trixie, `gcc-14-x86-64-linux-gnu`).
Testing was done against the **actual Debian 14.2.0-19 binaries** (extracted from
`deb.debian.org` pool debs) — see notes at the bottom.

## The n-day: CVE-2026-97034 / GO-2026-6857 (published 2026-11-11)

* Assigned to Go (cmd/go), fixed in Go 1.26.11 / 1.27.4 — but the vulnerable
  *mechanism lives in GCC's driver* and is **not patched in any GCC release**
  (14.x, 15.x, 16.x and master all still have it; behavior is ancient).
* Root cause: while building the link command, GCC's built-in `*link_command`
  spec evaluates `%:include(libgomp.spec)` (`-fopenmp`/`-fopenacc`),
  `%:include(libsanitizer.spec)` (`-fsanitize=*` + `-static`/`-static-lib*`),
  or `%:include(libitm.spec)` (`-fgnu-tm`). `include_spec_function()` does
  `find_a_file(&startfile_prefixes, ...)` and `read_specs()` on whatever it
  finds — **untrusted spec files are parsed and merged into the link command**.
  A spec file can redefine any spec:
  - `*linker:` → the *program* gcc execs for linking (clean arbitrary command
    execution) — works for spec files loaded at driver startup (`specs` in a
    `-B` dir).
  - `*endfile:` / `*lib:` / `*link_gomp:` … → injected **arguments** to the
    linker, e.g. `-plugin /attacker/pwn.so` → GNU ld `dlopen()`s it →
    `__attribute__((constructor))` runs → code execution.
* Search order (`find_a_file` over `startfile_prefixes`, priority-sorted):
  1. `-B` dirs (PREFIX_PRIORITY_B_OPT — **first**, wins over system files),
     probed as `<B>/<triple>/<ver>/`, `<B>/<triple>/`, `<B>/`, plus multilib
     siblings (`../lib64` etc. on multilib targets);
  2. gcc's own dir `/usr/lib/gcc/x86_64-linux-gnu/14/` (contains the system
     `libgomp.spec`, `libsanitizer.spec`, `libitm.spec`);
  3. standard startfile dirs, sysrooted variants;
  4. **fallback**: if nothing is found, `read_specs("libgomp.spec")` opens the
     name relative to the **CWD**.
* Also: a file literally named `specs` in a `-B` dir is auto-loaded at driver
  startup (`gcc.cc: specs_file = find_a_file(&startfile_prefixes, "specs", …)`)
  — no `-fopenmp`/`-fsanitize` needed at all.

## What actually triggers on Debian 14.2.0-19 (confirmed)

| # | Command | Result |
|---|---------|--------|
| 1 | `gcc -B<evil>/ a.c` with `<evil>/specs` = `*linker: /tmp/pwn.sh` | **RCE** — gcc execs `/tmp/pwn.sh` *instead of collect2/ld* (strace: `execve("/tmp/pwn.sh", [ ...full ld argv... ])`) |
| 2 | `gcc -fopenmp -B<evil>/ a.c` with `<evil>/libgomp.spec` injecting `-plugin evil.so` | **RCE** — ld dlopens attacker .so, constructor runs (CVE-2026-97034 mechanism) |
| 3 | `gcc -fsanitize=address -static-libasan -B<evil>/ a.c` + `<evil>/libsanitizer.spec` | **RCE** — same via `%:include(libsanitizer.spec)` |
| 4 | `gcc -fgnu-tm -B<evil>/ a.c` + `<evil>/libitm.spec` | **RCE** — same via `%:include(libitm.spec)` |
| 5 | `gcc -wrapper '/bin/sh,-c,id>...' a.c` | RCE — **by design** (documented option) |
| 6 | `gcc -fplugin=evil.so a.c` | RCE — **by design** (documented option) |

Attack preconditions for #1–#4: attacker must get the *victim's gcc invocation*
to include `-B<attacker-dir>/` (or `-specs=<file>`, or `GCC_EXEC_PREFIX`) —
i.e. untrusted build files (Makefile/CMake/configure `LDFLAGS`, `#cgo LDFLAGS`
pre-1.26.11, CI "compile this repo" scenarios). No compiler flags needed for #1
beyond the `-B` itself.

## What does *not* trigger on a stock Debian 14.2.0-19 (and why)

* **`libgomp.spec`/`libsanitizer.spec` in the CWD + `-fopenmp`/`-fsanitize=… -static-lib*`**:
  no trigger — Debian ships the system spec files in
  `/usr/lib/gcc/x86_64-linux-gnu/14/` (package `gcc-14-x86-64-linux-gnu`), and
  the gcc dir is probed *before* the CWD fallback. On toolchains that *don't*
  ship those files (musl-cross, minimal/vendor toolchains), the CWD fallback is
  exactly CVE-2026-97034's "working directory" scenario → RCE with no `-B`.
  (Distracting the system files also works via `-B` alone — see #2–#4.)
* **`-L<dir>` (the CVE text's "-L directories")**: no trigger — the gcc-14/15/16
  driver never puts `-L` dirs into `startfile_prefixes` (verified in source +
  `gcc -print-search-dirs -L…` + strace). Go's fix scans `-L` dirs anyway
  ("better to be safe"), and their advisory wording overstates the GCC side;
  the exploitable dirs are `-B`, sysroot variants, and the CWD fallback.
* **`--sysroot=<evil>`**: does not relocate gcc's spec search on 14.x (gcc's
  own `/usr/lib/gcc/...` dir is probed first and hits); the Go-side
  CVE-2026-97033 sysroot claims mainly concern clang and CRT/subprogram
  relocation in other configs.
* Debian security tracker for `gcc-14` (trixie) lists only libstdc++/DoS-ish
  open CVEs — nothing driver-side. The spec-file behavior is treated by GCC
  upstream as working-as-designed (`SECURITY.txt`: plugin/spec mechanisms are
  documented features; GCC has no patch).

## Other command-execution primitives in gcc 14.2 (for completeness)

* `-wrapper <cmd>` — wraps *every* subcommand execution (documented).
* `-fplugin=<so>` / `-S plugin` — dlopen of attacker code (documented).
* `-specs=<file>` — load arbitrary spec file (documented; same primitives as above).
* `@response-file` argument injection — if a build globbs files into a gcc
  command line (`gcc *.c` / `gcc $FILES`), a file named `@evil` is parsed as a
  response file containing arbitrary gcc options → `-wrapper`/`-B`/`-fplugin`.
* env: `GCC_EXEC_PREFIX`, `COMPILER_PATH`, `LIBRARY_PATH`, `COLLECT_GCC_OPTIONS`.
* Linker-side (binutils, not gcc): ld linker-script `PLUGIN("…")` via
  `-Wl,-syslibroot=<file>`/positional script inputs; LTO objects with
  `.gnu.lto_*` sections invoking the plugin path (CVE-2026-97038 family).
* PATH hijack of `as`/`ld` (gcc runs them via PATH — observed in strace).

## Bottom line

Yes — Debian 14.2.0-19 can be triggered into arbitrary command execution.
The best n-day anchor is **CVE-2026-97034 (GO-2026-6857)**: GCC-side unpatched,
exploitable via spec-file injection (demonstrated: `poc.sh`), and distros
consider it a Go-side issue, so **no gcc update fixes it**. Realistic exposure
requires attacker influence over compiler flags or a toolchain missing the
system spec files; with full flag control, `-wrapper`/`-fplugin` make it
trivial by design.

## Repro notes

* `poc.sh` in this dir is self-contained (vector 1 + optional vector 2).
* Local box is Ubuntu 26.04; for fidelity the Debian trixie debs were extracted:
  `gcc-14-x86-64-linux-gnu`, `cpp-14-x86-64-linux-gnu`, `gcc-14-base`,
  `libgcc-14-dev` (all `14.2.0-19`) from `deb.debian.org/debian/pool/main/g/gcc-14/`
  into `/tmp/tgcc/root`, run as `/tmp/tgcc/root/usr/bin/gcc-14`.
* Key evidence:
  * `gcc-14 -v -B<evil>/ a.c` prints `Reading specs from <evil>/specs`, and the
    link command becomes `<evil>/pwn.sh -plugin … -o a.out …`.
  * `strace -f -e trace=access` shows `-B` dir probed *before*
    `/usr/lib/gcc/x86_64-linux-gnu/14/libgomp.spec`.
  * Source: `gcc/gcc.cc` (releases/gcc-14): `include_spec_function()`,
    `specs_file = find_a_file(&startfile_prefixes, "specs", R_OK, true)`,
    `add_prefix(&startfile_prefixes, arg, …, PREFIX_PRIORITY_B_OPT, …)` for `-B`.
