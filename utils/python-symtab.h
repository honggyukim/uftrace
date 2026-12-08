#ifndef UFTRACE_PYTHON_SYMTAB_H
#define UFTRACE_PYTHON_SYMTAB_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#define UFTRACE_PYTHON_SYMTAB_HDRSZ 48
#define UFTRACE_PYTHON_SHMEM_NAME_LEN 96

/*
 * The count and offset are published together after an entry is written.
 * The header is padded to the same size as the symbol file header.
 */
union uftrace_python_symtab {
	uint64_t val;
	struct {
		uint32_t count;
		uint32_t offset;
	};
	char padding[UFTRACE_PYTHON_SYMTAB_HDRSZ];
};

static inline void python_shmem_name(char *buf, size_t len, const char *id,
				     pid_t pid, bool debug)
{
	if (id && *id)
		snprintf(buf, len, "/uftrace-python-%s%s-%d", debug ? "dbg-" : "", id, pid);
	else
		snprintf(buf, len, "/uftrace-python-%s%d", debug ? "dbg-" : "", pid);
}

#endif
