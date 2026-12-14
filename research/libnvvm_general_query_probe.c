#define _GNU_SOURCE
#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

typedef int (*ver_fn)(int*,int*);
typedef int (*ir_fn)(int*,int*,int*,int*);
typedef const char *(*err_fn)(int);
static ver_fn V; static ir_fn I; static err_fn E;
static int base[6]; static _Atomic unsigned long mismatches;
static const int ecodes[]={-1024,-1,0,1,2,3,4,5,6,7,8,9,10,11,12,31,INT_MAX,INT_MIN};
static char estr[18][256];

static int baseline(void){
 int rv=V(&base[0],&base[1]),ri=I(&base[2],&base[3],&base[4],&base[5]);
 printf("BASE rv=%d v=%d.%d ri=%d ir=%d.%d dbg=%d.%d\n",rv,base[0],base[1],ri,base[2],base[3],base[4],base[5]);
 return rv||ri;
}

struct emsg { int nullp; size_t len; char s[256]; };
static int probe_errors(void){
 int failures=0;
 for(size_t k=0;k<sizeof(ecodes)/sizeof(ecodes[0]);k++){
  int fd[2]; if(pipe(fd)) return 1; pid_t p=fork(); if(p<0)return 1;
  if(!p){ close(fd[0]); struct emsg m={0}; const char*s=E(ecodes[k]);
   if(!s){m.nullp=1; strcpy(m.s,"<NULL>"); m.len=6;}
   else {m.len=strnlen(s,4096); if(m.len>=4096)_exit(91); snprintf(m.s,sizeof(m.s),"%s",s);}
   (void)!write(fd[1],&m,sizeof(m)); close(fd[1]); _exit(0);
  }
  close(fd[1]); struct emsg m={0}; ssize_t n=read(fd[0],&m,sizeof(m)); close(fd[0]); int st=0; waitpid(p,&st,0);
  int ok=WIFEXITED(st)&&WEXITSTATUS(st)==0&&n==(ssize_t)sizeof(m);
  printf("ERR code=%d ok=%d exit=%d signal=%d null=%d len=%zu text=%s\n",ecodes[k],ok,WIFEXITED(st)?WEXITSTATUS(st):-1,WIFSIGNALED(st)?WTERMSIG(st):0,m.nullp,m.len,ok?m.s:"<unavailable>");
  if(!ok){failures++; strcpy(estr[k],"<FAILED>");} else snprintf(estr[k],sizeof(estr[k]),"%s",m.s);
 }
 return failures;
}

static int redzones(void){
 const uint64_t C=UINT64_C(0xd15ea5edcafef00d);
 struct {uint64_t pre[4];int a,b;uint64_t post[4];} v;
 struct {uint64_t pre[4];int a,b,c,d;uint64_t post[4];} ir;
 for(int j=0;j<4;j++)v.pre[j]=v.post[j]=ir.pre[j]=ir.post[j]=C;
 v.a=v.b=0x41414141; ir.a=ir.b=ir.c=ir.d=0x42424242;
 int rv=V(&v.a,&v.b),ri=I(&ir.a,&ir.b,&ir.c,&ir.d),can=1;
 for(int j=0;j<4;j++)if(v.pre[j]!=C||v.post[j]!=C||ir.pre[j]!=C||ir.post[j]!=C)can=0;
 int sem=!rv&&!ri&&v.a==base[0]&&v.b==base[1]&&ir.a==base[2]&&ir.b==base[3]&&ir.c==base[4]&&ir.d==base[5];
 printf("RED canary=%d semantic=%d rv=%d ri=%d\n",can,sem,rv,ri); return !(can&&sem);
}

static void guard_child(int n,int idx,int end){
 long ps=sysconf(_SC_PAGESIZE); if(ps<=0)_exit(80); size_t z=(size_t)ps;
 unsigned char*m=mmap(0,z*3,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); if(m==MAP_FAILED)_exit(81);
 if(mprotect(m+z,z,PROT_READ|PROT_WRITE))_exit(82);
 int*g=end?(int*)(void*)(m+2*z-sizeof(int)):(int*)(void*)(m+z); *g=0x51515151;
 int x[4]={1,2,3,4},*p[4]={&x[0],&x[1],&x[2],&x[3]}; p[idx]=g;
 int rc=n==2?V(p[0],p[1]):I(p[0],p[1],p[2],p[3]); _exit(rc?83:0);
}
static int guards(void){int fail=0; for(int n=2;n<=4;n+=2)for(int i=0;i<n;i++)for(int e=0;e<2;e++){
 pid_t p=fork();if(p<0)return 1;if(!p)guard_child(n,i,e);int st=0;waitpid(p,&st,0);int ok=WIFEXITED(st)&&WEXITSTATUS(st)==0;
 printf("GUARD api=%s index=%d edge=%s ok=%d exit=%d signal=%d\n",n==2?"nvvmVersion":"nvvmIRVersion",i,e?"after":"before",ok,WIFEXITED(st)?WEXITSTATUS(st):-1,WIFSIGNALED(st)?WTERMSIG(st):0);if(!ok)fail++;}return fail;}

struct ta{unsigned id,iters;};
static void*worker(void*o){struct ta*a=o;for(unsigned i=0;i<a->iters;i++){
 int x[6]={11,12,13,14,15,16};int rv=V(&x[0],&x[1]),ri=I(&x[2],&x[3],&x[4],&x[5]);
 if(rv||ri||memcmp(x,base,sizeof(base)))atomic_fetch_add(&mismatches,1);
 size_t k=(i+a->id)%12;const char*s=E(ecodes[k]);if(!s||strcmp(s,estr[k]))atomic_fetch_add(&mismatches,1);
 }return 0;}
static int concurrent(void){enum{N=12,IT=25000};pthread_t t[N];struct ta a[N];atomic_store(&mismatches,0);
 for(unsigned i=0;i<N;i++){a[i]=(struct ta){i,IT};if(pthread_create(&t[i],0,worker,&a[i]))return 1;}
 for(int i=0;i<N;i++){if(pthread_join(t[i],0))return 1;}
 unsigned long m=atomic_load(&mismatches);
 printf("CONC threads=%d iterations_per_thread=%d total=%d mismatches=%lu\n",N,IT,N*IT,m);return m!=0;}

int main(int ac,char**av){if(ac!=2){fprintf(stderr,"usage: %s /path/libnvvm.so\n",av[0]);return 2;}
 void*h=dlopen(av[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"dlopen: %s\n",dlerror());return 2;}
#define SYM(x,n) do{dlerror();*(void**)(&x)=dlsym(h,n);const char*e=dlerror();if(e||!x){fprintf(stderr,"dlsym %s: %s\n",n,e?e:"missing");return 2;}}while(0)
 SYM(V,"nvvmVersion");SYM(I,"nvvmIRVersion");SYM(E,"nvvmGetErrorString");
 int f=0;f+=baseline();f+=probe_errors();f+=redzones();f+=guards();
 int q=0x61616161,rv=V(&q,&q),vf=q;q=0x62626262;int ri=I(&q,&q,&q,&q);printf("ALIAS rv=%d vfinal=%d ri=%d irfinal=%d\n",rv,vf,ri,q);
 f+=concurrent();printf("SUMMARY failures=%d\n",f);dlclose(h);return f?20:0;
}
