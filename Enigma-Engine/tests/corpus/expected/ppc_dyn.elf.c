
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall _start()

{
  int iVar1;
  iVar1 = 00000000.plt_pic32.fib(10);
  00000000.plt_pic32.prctl();
  00000000.plt_pic32.syscall(iVar1);
  00000000.plt_pic32.ptrace(iVar1);
  00000000.plt_pic32.scanf();
  00000000.plt_pic32.malloc(iVar1);
  00000000.plt_pic32.free(iVar1);
  00000000.plt_pic32.setvbuf();
  00000000.plt_pic32.write();
  00000000.plt_pic32.getenv();
  00000000.plt_pic32.prctl(*_g_data + iVar1);
  return;
}

void __stdcall 00000000.plt_pic32.fib()

{
                    /* WARNING: Could not recover jumptable at 0x00010410. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam00048598)();
  return;
}

void __stdcall 00000000.plt_pic32.prctl()

{
                    /* WARNING: Could not recover jumptable at 0x00010420. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam0004859c)();
  return;
}

void __stdcall 00000000.plt_pic32.syscall()

{
                    /* WARNING: Could not recover jumptable at 0x00010430. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485a0)();
  return;
}

void __stdcall 00000000.plt_pic32.ptrace()

{
                    /* WARNING: Could not recover jumptable at 0x00010440. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485a4)();
  return;
}

void __stdcall 00000000.plt_pic32.scanf()

{
                    /* WARNING: Could not recover jumptable at 0x00010450. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485a8)();
  return;
}

void __stdcall 00000000.plt_pic32.malloc()

{
                    /* WARNING: Could not recover jumptable at 0x00010460. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485ac)();
  return;
}

void __stdcall 00000000.plt_pic32.free()

{
                    /* WARNING: Could not recover jumptable at 0x00010470. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485b0)();
  return;
}

void __stdcall 00000000.plt_pic32.setvbuf()

{
                    /* WARNING: Could not recover jumptable at 0x00010480. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485b4)();
  return;
}

void __stdcall 00000000.plt_pic32.write()

{
                    /* WARNING: Could not recover jumptable at 0x00010490. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485b8)();
  return;
}

void __stdcall 00000000.plt_pic32.getenv()

{
                    /* WARNING: Could not recover jumptable at 0x000104a0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*pcRam000485bc)();
  return;
}

int __stdcall fib(int param_1)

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
    iVar2 = 00000000.plt_pic32.fib(param_1 + -1);
    param_1 = param_1 + -2;
    iVar3 = iVar3 + iVar2;
  }
  return param_1 + iVar3;
}

