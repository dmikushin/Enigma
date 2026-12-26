
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall _start()

{
  void *pvVar1;
  char *pcVar2;
  void *extraout_r0;
  char *extraout_r1;
  int extraout_r2;
  size_t extraout_r3;
  pvVar1 = (void *)fib(10);
  prctl();
  syscall(pvVar1);
  pcVar2 = (char *)ptrace(pvVar1);
  scanf(pcVar2);
  malloc((size_t)pvVar1);
  free(pvVar1);
  setvbuf(extraout_r0,extraout_r1,extraout_r2,extraout_r3);
  write();
  getenv();
                    /* WARNING: Could not recover jumptable at 0x000103d8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_prctl)(*_g_data + (int)pvVar1);
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall fib()

{
                    /* WARNING: Could not recover jumptable at 0x000103c8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_fib)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall prctl()

{
                    /* WARNING: Could not recover jumptable at 0x000103d8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_prctl)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall syscall()

{
                    /* WARNING: Could not recover jumptable at 0x000103e8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_syscall)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall ptrace()

{
                    /* WARNING: Could not recover jumptable at 0x000103f8. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_ptrace)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
int __stdcall scanf(char *param_1,...)

{
  int iVar1;
                    /* WARNING: Could not recover jumptable at 0x00010408. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (*_scanf)(param_1);
  return iVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void * __stdcall malloc(size_t param_1)

{
  void *pvVar1;
                    /* WARNING: Could not recover jumptable at 0x00010418. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  pvVar1 = (void *)(*_malloc)(param_1);
  return pvVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall free(void *param_1)

{
                    /* WARNING: Could not recover jumptable at 0x00010428. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_free)(param_1);
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
int __stdcall setvbuf(void *param_1, char *param_2, int param_3, size_t param_4)

{
  int iVar1;
                    /* WARNING: Could not recover jumptable at 0x00010438. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  iVar1 = (*_setvbuf)(param_1);
  return iVar1;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall write()

{
                    /* WARNING: Could not recover jumptable at 0x00010448. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_write)();
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall getenv()

{
                    /* WARNING: Could not recover jumptable at 0x00010458. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*_getenv)();
  return;
}

int __stdcall fib(int param_1)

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

void __stdcall func_0x103a0()

{
                    /* WARNING: Could not recover jumptable at 0x000103ac. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000304d4)();
  return;
}

