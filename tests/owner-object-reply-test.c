/* Portable object parser regression, no KVM, BPF, keys or sockets. */
#include "arcum.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "FAIL owner object parser line %d: %s\n",__LINE__,#x); \
    return 1; \
} } while (0)

static int reject(const uint8_t *p, size_t n) {
    uint8_t *out=(uint8_t *)(uintptr_t)1;
    size_t len=999;
    int rc=arcum_owner_parse_get_reply(p,n,&out,&len);
    return rc!=0 && out==NULL && len==0;
}
int main(void) {
    uint8_t *out=NULL;
    size_t len=0;
    CHECK(arcum_owner_parse_get_reply((const uint8_t *)"OK pt=\n",7,&out,&len)==0);
    CHECK(out!=NULL && len==0);
    free(out);
    static const uint8_t good[]="OK pt=00ff01807f\n";
    CHECK(arcum_owner_parse_get_reply(good,sizeof good-1,&out,&len)==0);
    CHECK(len==5 && out[0]==0 && out[1]==255 &&
          out[2]==1 && out[3]==128 && out[4]==127);
    memset(out,0,len);
    free(out);
    CHECK(arcum_owner_put_reply_success((const uint8_t *)"OK\n",3));
    CHECK(!arcum_owner_put_reply_success((const uint8_t *)"OK",2));
    CHECK(!arcum_owner_put_reply_success((const uint8_t *)"OKAY\n",5));
    CHECK(!arcum_owner_put_reply_success((const uint8_t *)"OK\n\0x",5));
    CHECK(!arcum_owner_put_reply_success((const uint8_t *)"ERR locked\n",11));
    CHECK(reject(NULL,7));
    CHECK(reject((const uint8_t *)"OK",2));
    CHECK(reject((const uint8_t *)"OK pt=",6));
    CHECK(reject((const uint8_t *)"OK pt=0\n",8));
    CHECK(reject((const uint8_t *)"OK pt=0G\n",9));
    CHECK(reject((const uint8_t *)"OK pt=0A\n",9));
    CHECK(reject((const uint8_t *)"ERR notfound\n",13));
    CHECK(reject((const uint8_t *)"OK pt=00",8));
    CHECK(reject((const uint8_t *)"OK pt=00\n\0evil",14));
    CHECK(reject((const uint8_t *)"OK pt=\r\n",8));
    static const uint8_t nul[]={'O','K',' ','p','t','=',0,'0','\n'};
    CHECK(reject(nul,sizeof nul));
    CHECK(arcum_owner_parse_get_reply(good,sizeof good-1,NULL,&len)==-1);
    CHECK(arcum_owner_parse_get_reply(good,sizeof good-1,&out,NULL)==-1);
    size_t maxpt=(ARCUM_CHANNEL_MAX_PLAIN-7u)/2u;
    uint8_t *big=malloc(8+2*maxpt);
    CHECK(big);
    memcpy(big,"OK pt=",6);
    memset(big+6,'a',2*maxpt);
    big[6+2*maxpt]='\n';
    CHECK(arcum_owner_parse_get_reply(big,7+2*maxpt,&out,&len)==0);
    CHECK(len==maxpt && out[0]==0xaa && out[len-1]==0xaa);
    memset(out,0,len);free(out);
    big[7+2*maxpt] = 'x';
    CHECK(reject(big,8+2*maxpt));  /* > one frame */
    free(big);
    puts("PASS strict owner object GET/PUT replies: canonical, binary, max frame and negative controls");
    return 0;
}
