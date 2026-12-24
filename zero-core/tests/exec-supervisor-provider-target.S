    .section .text
    .global _start
    .type _start, %function
/* Deliberately minimal static provider fixture. pause(2) sleeps until the
 * supervisor sends SIGTERM through the retained pidfd. */
_start:
1:
    mov x8, #29
    svc #0
    b 1b
