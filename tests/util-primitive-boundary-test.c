/* T-089/090/091: production util.c hex bounds, failed decode zeroing, RNG progress. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <sys/syscall.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static int injected_zero, injected_eintr, injected_short, rng_calls;
extern long __real_syscall(long number, ...);
long __wrap_syscall(long number, ...) {
    if (number != SYS_getrandom) { errno = ENOSYS; return -1; }
    rng_calls++;
    if (injected_zero) return 0;
    if (injected_eintr) { injected_eintr=0;errno=EINTR;return -1; }
    if (injected_short) { injected_short=0; return 1; }
    errno=EIO;return -1;
}
#define CHECK(x,msg) do { if(!(x)) { fprintf(stderr,"FAIL util primitives %s line=%d\n",msg,__LINE__);return 1;} }while(0)
int main(int argc,char **argv) {
    uint8_t in[512]={0}, out[512]={0}; char hex[1025]={0};
    if(argc==2 && !strcmp(argv[1],"--red-overflow-encode")) {
       (void)arcum_hex_encode(in, SIZE_MAX/2u+1u, hex, 1u);return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--red-overflow-decode")) {
       (void)arcum_hex_decode_exact("", out, SIZE_MAX/2u+1u);return 0;
    }
    if(argc==2 && !strcmp(argv[1],"--red-rng-zero")) {
       injected_zero=1;(void)arcum_random(out,32);return 0;
    }
    for(size_t n=0;n<=512;n++) {
        for(size_t i=0;i<n;i++)in[i]=(uint8_t)(i*29u+n);
        memset(hex,0x55,sizeof hex);
        CHECK(arcum_hex_encode(in,n,hex,sizeof hex)==0,"valid encode");
        CHECK(strlen(hex)==n*2,"encoded length");
        memset(out,0xaa,sizeof out);
        CHECK(arcum_hex_decode_exact(hex,out,n)==0,"valid decode");
        CHECK(memcmp(in,out,n)==0,"roundtrip bytes");
        if(n)CHECK(arcum_hex_encode(in,n,hex,n*2)!=0,"encode cap boundary");
    }
    memset(out,0xa5,sizeof out);
    CHECK(arcum_hex_encode(in,SIZE_MAX/2u+1u,hex,1u)!=0,"encode overflow rejection");
    CHECK(arcum_hex_decode_exact("",out,SIZE_MAX/2u+1u)!=0,"decode overflow rejection");
    out[0]=0xa5;out[1]=0xa5;
    CHECK(arcum_hex_decode_exact("12z4",out,2)!=0,"bad nibble");
    CHECK(out[0]==0 && out[1]==0,"failed decode clears output");
    out[0]=0xa5;out[1]=0xa5;
    CHECK(arcum_hex_decode_exact("12",out,2)!=0,"bad length");
    CHECK(out[0]==0 && out[1]==0,"bad length clears output");
    uint8_t dest[32];injected_zero=1; rng_calls=0;
    CHECK(arcum_random(dest,sizeof dest)!=0,"zero-progress getrandom must fail");
    CHECK(rng_calls==1,"zero getrandom cannot loop");
    injected_zero=0;injected_eintr=1; rng_calls=0;
    CHECK(arcum_random(dest,sizeof dest)!=0 && rng_calls==2,"EINTR retry then EIO");
    injected_short=1; rng_calls=0;
    CHECK(arcum_random(dest,sizeof dest)!=0 && rng_calls==2,"short read then error");
    puts("PASS T-089/T-090/T-091 util boundary: 513 hex roundtrips, overflow, zeroized decode, RNG faults");
    return 0;
}
