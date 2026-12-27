
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void _start(void)

{
  int iVar1;
  
  iVar1 = _0000000_plt_pic32_fib(10);
  _0000000_plt_pic32_prctl();
  _0000000_plt_pic32_syscall(iVar1);
  _0000000_plt_pic32_ptrace(iVar1);
  _0000000_plt_pic32_scanf();
  _0000000_plt_pic32_malloc(iVar1);
  _0000000_plt_pic32_free(iVar1);
  _0000000_plt_pic32_setvbuf();
  _0000000_plt_pic32_write();
  _0000000_plt_pic32_getenv();
  _0000000_plt_pic32_prctl(*_g_data + iVar1);
  return;
}


void _0000000_plt_pic32_fib(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010410. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam00048598)();
  return;
}


void _0000000_plt_pic32_prctl(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010420. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam0004859c)();
  return;
}


void _0000000_plt_pic32_syscall(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010430. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485a0)();
  return;
}


void _0000000_plt_pic32_ptrace(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010440. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485a4)();
  return;
}


void _0000000_plt_pic32_scanf(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010450. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485a8)();
  return;
}


void _0000000_plt_pic32_malloc(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010460. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485ac)();
  return;
}


void _0000000_plt_pic32_free(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010470. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485b0)();
  return;
}


void _0000000_plt_pic32_setvbuf(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010480. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485b4)();
  return;
}


void _0000000_plt_pic32_write(void)

{
                    /* WARNING: Could not recover jumptable at 0x00010490. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485b8)();
  return;
}


void _0000000_plt_pic32_getenv(void)

{
                    /* WARNING: Could not recover jumptable at 0x000104a0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485bc)();
  return;
}


int fib(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar1 = param_1;
  if (0 < param_1) {
    iVar1 = 1;
  }
  iVar1 = ((param_1 - iVar1) + 1U >> 1) + 1;
  iVar3 = 0;
  while (iVar1 = iVar1 + -1, iVar1 != 0) {
    iVar2 = _0000000_plt_pic32_fib(param_1 + -1);
    param_1 = param_1 + -2;
    iVar3 = iVar3 + iVar2;
  }
  return param_1 + iVar3;
}

