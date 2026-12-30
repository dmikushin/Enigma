
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void _start(void)

{
  void *pvVar1;
  void *extraout_r0;
  int iVar2;
  undefined4 extraout_r1;
  char *extraout_r1_00;
  void *extraout_r1_01;
  int extraout_r2;
  undefined4 extraout_r2_00;
  size_t extraout_r3;
  undefined4 extraout_r3_00;
  longlong lVar3;
  
  pvVar1 = (void *)fib(10);
  prctl((int)pvVar1);
  lVar3 = syscall(pvVar1,extraout_r1);
  lVar3 = ptrace((int)pvVar1,(int)((ulonglong)lVar3 >> 0x20));
  scanf((char *)lVar3,(int)((ulonglong)lVar3 >> 0x20));
  malloc((size_t)pvVar1);
  free(pvVar1);
  iVar2 = setvbuf(extraout_r0,extraout_r1_00,extraout_r2,extraout_r3);
  lVar3 = write(iVar2,extraout_r1_01,CONCAT44(extraout_r3_00,extraout_r2_00));
  getenv((char *)lVar3);
                    /* WARNING: Could not recover jumptable at 0x000103d8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_prctl)(*_g_data + (int)pvVar1);
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void fib(void)

{
                    /* WARNING: Could not recover jumptable at 0x000103c8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_fib)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int prctl(int param_1,...)

{
  int iVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000103d8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (*_prctl)(param_1);
  return iVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong syscall(longlong param_1,...)

{
  longlong lVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000103e8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  lVar1 = (*_syscall)();
  return lVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong ptrace(int param_1,...)

{
  longlong lVar1;
  
                    /* WARNING: Could not recover jumptable at 0x000103f8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  lVar1 = (*_ptrace)(param_1);
  return lVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int scanf(char *param_1,...)

{
  int iVar1;
  
                    /* WARNING: Could not recover jumptable at 0x00010408. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (*_scanf)(param_1);
  return iVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void * malloc(size_t param_1)

{
  void *pvVar1;
  
                    /* WARNING: Could not recover jumptable at 0x00010418. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  pvVar1 = (void *)(*_malloc)(param_1);
  return pvVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void free(void *param_1)

{
                    /* WARNING: Could not recover jumptable at 0x00010428. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_free)(param_1);
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int setvbuf(void *param_1,char *param_2,int param_3,size_t param_4)

{
  int iVar1;
  
                    /* WARNING: Could not recover jumptable at 0x00010438. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (*_setvbuf)(param_1);
  return iVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong write(int param_1,void *param_2,ulonglong param_3)

{
  longlong lVar1;
  
                    /* WARNING: Could not recover jumptable at 0x00010448. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  lVar1 = (*_write)(param_1,param_2,(int)param_3,(int)(param_3 >> 0x20));
  return lVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

char * getenv(char *param_1)

{
  char *pcVar1;
  
                    /* WARNING: Could not recover jumptable at 0x00010458. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  pcVar1 = (char *)(*_getenv)(param_1);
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


void func_0x103a0(void)

{
                    /* WARNING: Could not recover jumptable at 0x000103ac. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000304d4)();
  return;
}

