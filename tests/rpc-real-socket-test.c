/* T-095: real local AF_UNIX legacy RPC positive/negative integration. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "arcum.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(e,m) do{if(!(e)){fprintf(stderr,"FAIL T-095 %s at line %d errno=%d\n",m,__LINE__,errno);return 1;}}while(0)
static int put_all(int fd,const void *buf,size_t n) {
 const char *b=buf;size_t off=0;
 while(off<n){ssize_t w=write(fd,b+off,n-off);if(w<0&&errno==EINTR)continue;if(w<=0)return -1;off+=(size_t)w;}
 return 0;
}
static int server(int listenfd,int mode) {
 int fd=accept(listenfd,NULL,NULL);
 if(fd<0)return 2;
 char cmd[64];size_t n=0;
 for(;;) {
   ssize_t got=read(fd,cmd+n,sizeof cmd-n);
   if(got<=0){close(fd);return 3;}
   n+=(size_t)got;
   if(memchr(cmd,'\n',n))break;
   if(n==sizeof cmd){close(fd);return 4;}
 }
 if(n!=7||memcmp(cmd,"STATUS\n",7)!=0){close(fd);return 5;}
 int rc=0;
 if(mode==0)rc=put_all(fd,"OK\n",3);
 else if(mode==1)rc=put_all(fd,"OK",2);
 else if(mode==2){const char x[5]={'O','K','\0','X','\n'};rc=put_all(fd,x,5);}
 else if(mode==3)rc=put_all(fd,"OK\nX",4);
 else if(mode==4){if(put_all(fd,"O",1))rc=-1;usleep(10000);if(put_all(fd,"K\n",2))rc=-1;}
 close(fd);
 return rc?6:0;
}
int main(void) {
 alarm(12);
 char dir[]="/tmp/arcum-rpc-real-XXXXXX";
 CHECK(mkdtemp(dir)!=NULL,"create fixture");
 char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
 CHECK(snprintf(path,sizeof path,"%s/sock",dir)<(int)sizeof path,"socket path");
 for(int mode=0;mode<=5;mode++){
   int listenfd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
   CHECK(listenfd>=0,"socket");
   struct sockaddr_un addr={0};addr.sun_family=AF_UNIX;
   memcpy(addr.sun_path,path,strlen(path)+1);
   CHECK(bind(listenfd,(struct sockaddr *)&addr,sizeof addr)==0,"bind");
   CHECK(listen(listenfd,1)==0,"listen");
   pid_t pid=fork();CHECK(pid>=0,"fork");
   if(pid==0){int rc=server(listenfd,mode);_exit(rc);}
   char *reply=(char *)(uintptr_t)1;
   int result=arcum_rpc(path,"STATUS",&reply);
   if(mode==0||mode==4){
     CHECK(result==0 && reply!=NULL && strcmp(reply,"OK")==0,"valid real socket reply");
     free(reply);
   } else {
     CHECK(result!=0 && reply==NULL,"malformed real socket reply rejected");
   }
   int st=0;
   CHECK(waitpid(pid,&st,0)==pid && WIFEXITED(st) && WEXITSTATUS(st)==0,"server process exit");
   CHECK(close(listenfd)==0 && unlink(path)==0,"cleanup socket");
 }
 CHECK(rmdir(dir)==0,"remove fixture");
 puts("PASS T-095 real Unix socket RPC: complete/fragmented success and 4 failure cases");
 return 0;
}
