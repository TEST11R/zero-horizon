#ifndef ARCUM_SECRETMEM_LAYOUT_H
#define ARCUM_SECRETMEM_LAYOUT_H
#include <stddef.h>

/* Wipe an entire secret mapping except two validated, non-overlapping ranges.
 * Used for live channel state and the process capability MAC key on LOCK. */
int arcum_secretmem_wipe_except_two(void *mapping, size_t mapping_len,
    size_t first_offset, size_t first_len,
    size_t second_offset, size_t second_len);

#endif
