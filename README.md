# gcc spec-file injection — arbitrary command execution test-suite

A self-contained test-suite / PoC that checks whether a given GCC will
**execute arbitrary commands via untrusted spec files** — the GCC-side
mechanism behind **CVE-2026-97034 / GO-2026-6857** (Go security advisory,
2026-11-11). The vulnerable code lives in **GCC's driver** and is **unpatched
in every GCC release** (14.x / 15.x / 16.x / master): distros only fixed the
Go toolchain side, so stock compilers remain affected.

Verified in particular against **`gcc (Debian 14.2.0-19) 14.2.0`** (Debian
trixie binaries) and Ubuntu's gcc-14 14.3.0 / gcc-15 15.2.0.

## Quick start

```sh
make test                                   # test the default 'gcc'
make CC=/tmp/tgcc/root/usr/bin/gcc-14 test  # test a specific gcc
```

## Principle (one paragraph)

The gcc driver builds the linker command line by expanding a mini template
language ("specs"). While expanding the built-in `*link_command` spec it
evaluates `%:include(libgomp.spec)` (with `-fopenmp`/`-fopenacc`),
`%:include(libsanitizer.spec)` (`-fsanitize=*` + `-static`/`-static-lib*`)
or `%:include(libitm.spec)` (`-fgnu-tm`), and separately it auto-loads any
file named `specs` found in a `-B` directory at startup. Both lookups use
`find_a_file(&startfile_prefixes, ...)`, whose search order puts **`-B`
directories first** (shadowing the system files) and falls back to the
**current working directory** when nothing is found. Whatever file is found
is **parsed as a spec file and merged into the link command** — and specs
*define which program gcc executes and with what arguments*:

```c
/* gcc/gcc.cc (releases/gcc-14) */
specs_file = find_a_file (&startfile_prefixes, "specs", R_OK, true);
if (specs_file != 0 && strcmp (specs_file, "specs"))
  read_specs (specs_file, true, false);          /* startup: -B dirs first */

static const char *
include_spec_function (int argc, const char **argv)   /* %:include(...) */
{
  file = find_a_file (&startfile_prefixes, argv[0], R_OK, true);
  read_specs (file ? file : argv[0], false, false);   /* fallback: CWD! */
  return NULL;
}
```

So an attacker-controlled spec file can:

* redefine `*linker:` → gcc **executes the attacker's program instead of
  the linker** (works for spec files loaded at driver startup, i.e. `specs`
  in a `-B` dir), or
* override any spec referenced after the include point — most robustly the
  one expanded **immediately after** it (`*link_gomp:`, `*link_libasan:`,
  `*link_itm:`) → inject **arguments into the ld command**, e.g.
  `-plugin attacker.so` → GNU ld `dlopen()`s it → the ELF constructor runs
  → code execution (this is what the mid-expansion `%:include` path
  allows).

Attack preconditions: the victim's gcc invocation must reference
attacker-controlled content — typically an untrusted build (Makefile /
CMake / configure `LDFLAGS` with `-B<dir>`, pre-1.26.11 `#cgo LDFLAGS`,
CI "build this repo" scenarios), or a toolchain that lacks the system spec
files (then a plain `libgomp.spec` in the CWD + `-fopenmp` fires).

## Test matrix

| # | Command (attacker-controlled bits in `<evil>/`) | Result on Debian 14.2.0-19 |
|---|---|---|
| V1 | `gcc -B<evil>/ src/victim.c` + `<evil>/specs` → `*linker: pwn.sh` | **RCE** — gcc execs `pwn.sh` instead of the linker |
| V2 | `gcc -fopenmp -B<evil>/ …` + `<evil>/libgomp.spec` → `-plugin evil.so` | **RCE** — ld dlopens the plugin (CVE-2026-97034 mechanism) |
| V3 | `gcc -fsanitize=address -static-libasan -B<evil>/ …` + `libsanitizer.spec` | **RCE** |
| V4 | `gcc -fgnu-tm -B<evil>/ …` + `libitm.spec` | **RCE** |
| V5 | `gcc -wrapper '/bin/sh,-c,…'` | RCE — **by design** (documented option) |
| V6 | `gcc -fplugin=evil.so` | RCE — **by design** (documented option) |
| NT1 | `libgomp.spec` in CWD + `-fopenmp` (no `-B`) | no trigger on stock distro installs (system spec file wins the search); fires on toolchains that ship no system spec files |
| NT2 | `-L<evil>` + `-fopenmp` | no trigger — gcc's driver never puts `-L` dirs into the spec search path (the advisory's `-L` wording overstates the GCC side) |

Evidence for the search order (why `-B` wins):

```
$ strace -f -e trace=access gcc-14 -fopenmp -B<evil>/ victim.c
access("<evil>/x86_64-linux-gnu/14/libgomp.spec", R_OK) = -1 ENOENT
access("<evil>/x86_64-linux-gnu/libgomp.spec",     R_OK) = -1 ENOENT
access("<evil>/libgomp.spec",                      R_OK) = 0        <- attacker file wins
$ gcc-14 -v -B<evil>/ victim.c
Reading specs from <evil>/specs
 <evil>/pwn.sh -plugin /usr/libexec/gcc/.../liblto_plugin.so ... -o a.out ...
```

## Files

* `Makefile` — the whole test-suite (`make test`, `make info`, `make clean`)
* `src/victim.c` — innocent program compiled by the "victim"
* `evil/` — malicious spec templates (`*.in`, paths substituted at build
  time), the fake linker `pwn.sh.in`, and the ld-plugin payload
* `poc.sh` — standalone single-shot PoC (no make required)
* `FINDINGS.md` — detailed research notes: trigger matrix, root cause with
  gcc.cc references, non-trigger analysis, other command-exec primitives
  (`-wrapper`, `-fplugin`, `-specs=`, `@response-files`, env vars, ld
  linker-script `PLUGIN()`)

## Notes

* Reproduction of the Debian trixie target: extract
  `gcc-14-x86-64-linux-gnu`, `cpp-14-x86-64-linux-gnu`, `gcc-14-base`,
  `libgcc-14-dev` (all `14.2.0-19`) from
  `deb.debian.org/debian/pool/main/g/gcc-14/` and run
  `<root>/usr/bin/gcc-14`.
* GCC upstream treats the spec/plugin machinery as documented features —
  there is no patch; see `FINDINGS.md` for the distro/advisory picture.

## References

* CVE-2026-97034 — https://www.cve.org/CVERecord?id=CVE-2026-97034
* Go advisory GO-2026-6857 — https://pkg.go.dev/vuln/GO-2026-6857
* Go issue 82576 — https://go.dev/issue/82576
* golang-announce — https://groups.google.com/g/golang-announce/c/iY8TY0wWgbM
* GCC `SECURITY.txt` — https://gcc.gnu.org/git/?p=gcc.git;a=blob;f=SECURITY.txt

*For security research / authorized testing only.*
