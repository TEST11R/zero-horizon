#include "arcum.h"

int main(void) {
    struct arcum_probe p;
    if (arcum_probe_run(&p) != 0) return 1;
    arcum_probe_json(&p, stdout);
    return 0;
}
