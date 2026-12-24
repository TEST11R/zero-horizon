#include "secretmem_layout.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

int arcum_secretmem_wipe_except_two(void *mapping, size_t mapping_len,
    size_t first_offset, size_t first_len,
    size_t second_offset, size_t second_len) {
    if (!mapping || mapping_len == 0 || first_len == 0 || second_len == 0 ||
        first_offset > mapping_len || first_len > mapping_len - first_offset ||
        second_offset > mapping_len || second_len > mapping_len - second_offset) {
        errno = EINVAL;
        return -1;
    }
    size_t first_end = first_offset + first_len;
    size_t second_end = second_offset + second_len;
    if (first_offset < second_offset) {
        if (first_end > second_offset) { errno = EINVAL; return -1; }
        explicit_bzero(mapping, first_offset);
        explicit_bzero((uint8_t *)mapping + first_end,
                       second_offset - first_end);
        explicit_bzero((uint8_t *)mapping + second_end,
                       mapping_len - second_end);
    } else {
        if (second_end > first_offset) { errno = EINVAL; return -1; }
        explicit_bzero(mapping, second_offset);
        explicit_bzero((uint8_t *)mapping + second_end,
                       first_offset - second_end);
        explicit_bzero((uint8_t *)mapping + first_end,
                       mapping_len - first_end);
    }
    return 0;
}
