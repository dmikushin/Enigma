
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void _start(undefined8 param_1,char *param_2,undefined8 param_3,size_t param_4)

{
  uint __request;
  int extraout_EDX;
  undefined4 extraout_EDX_00;
  undefined4 extraout_var;
  char *pcVar1;
  
  __request = fib(10);
  prctl(__request);
  syscall((ulong)__request);
  pcVar1 = (char *)(ulong)__request;
  ptrace(__request);
  scanf(pcVar1);
  malloc((ulong)__request);
  pcVar1 = (char *)(ulong)__request;
  free(pcVar1);
  setvbuf(pcVar1,param_2,extraout_EDX,param_4);
  write((int)pcVar1,param_2,CONCAT44(extraout_var,extraout_EDX_00));
  getenv(pcVar1);
                    /* WARNING: Could not recover jumptable at 0x00001570. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_prctl)(__request + iRam0000000000012048);
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void fib(void)

{
                    /* WARNING: Could not recover jumptable at 0x00001560. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_fib)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int prctl(int __option,...)

{
  int iVar1;
  
                    /* WARNING: Could not recover jumptable at 0x00001570. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (*_prctl)();
  return iVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long syscall(long __sysno,...)

{
  long lVar1;
  
                    /* WARNING: Could not recover jumptable at 0x00001580. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  lVar1 = (*_syscall)();
  return lVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

long ptrace(__ptrace_request __request,...)

{
  long lVar1;
  
                    /* WARNING: Could not recover jumptable at 0x00001590. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  lVar1 = (*_ptrace)();
  return lVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int scanf(char *param_1,...)

{
  int iVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000015a0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (*_scanf)();
  return iVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void * malloc(size_t param_1)

{
  void *pvVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000015b0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  pvVar1 = (void *)(*_malloc)();
  return pvVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void free(void *param_1)

{
                    /* WARNING: Could not recover jumptable at 0x000015c0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_free)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int setvbuf(void *param_1,char *param_2,int param_3,size_t param_4)

{
  int iVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000015d0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (*_setvbuf)();
  return iVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ssize_t write(int __fd,void *__buf,size_t __n)

{
  ssize_t sVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000015e0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  sVar1 = (*_write)();
  return sVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

char * getenv(char *__name)

{
  char *pcVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000015f0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  pcVar1 = (char *)(*_getenv)();
  return pcVar1;
}


int fib(int param_1)

{
  int iVar1;
  int iVar2;
  
  iVar2 = 0;
  for (; 1 < param_1; param_1 = param_1 + -2) {
    iVar1 = fib(param_1 + -1);
    iVar2 = iVar2 + iVar1;
  }
  return param_1 + iVar2;
}


void func_0x1550(void)

{
                    /* WARNING: Could not recover jumptable at 0x00001556. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam00000000000036e8)();
  return;
}

