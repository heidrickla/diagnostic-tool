/* Declarations only, for `cargo xtask clippy-windows` on a host without MSVC; never linked. */
#pragma once
#include <stddef.h>
void abort(void);
void *malloc(size_t);
void free(void *);
