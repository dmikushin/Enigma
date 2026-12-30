
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void _start(undefined8 param_1,char *param_2,undefined8 param_3,size_t param_4)

{
  uint uVar1;
  int extraout_EDX;
  char *pcVar2;
  void *pvVar3;
  
  uVar1 = fib(10);
  prctl(uVar1);
  syscall(uVar1);
  pcVar2 = (char *)(ulong)uVar1;
  ptrace();
  scanf(pcVar2);
  malloc((ulong)uVar1);
  pvVar3 = (void *)(ulong)uVar1;
  free(pvVar3);
  setvbuf(pvVar3,param_2,extraout_EDX,param_4);
  write();
  getenv();
                    /* WARNING: Could not recover jumptable at 0x00001570. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_prctl)(uVar1 + iRam0000000000012048);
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

void prctl(void)

{
                    /* WARNING: Could not recover jumptable at 0x00001570. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_prctl)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void syscall(void)

{
                    /* WARNING: Could not recover jumptable at 0x00001580. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_syscall)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void ptrace(void)

{
                    /* WARNING: Could not recover jumptable at 0x00001590. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_ptrace)();
  return;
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

void write(void)

{
                    /* WARNING: Could not recover jumptable at 0x000015e0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_write)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void getenv(void)

{
                    /* WARNING: Could not recover jumptable at 0x000015f0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_getenv)();
  return;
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

