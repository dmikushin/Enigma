
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
void __stdcall _start()

{
  int iVar1;
  iVar1 = (*_fib)(10);
  (*_prctl)(iVar1);
  (*_syscall)(iVar1);
  (*_ptrace)(iVar1);
  (*_scanf)();
  (*_malloc)(iVar1);
  (*_free)(iVar1);
  (*_setvbuf)();
  (*_write)();
  (*_getenv)();
  (*_prctl)(*_g_data + iVar1);
  return;
}


/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
int __stdcall fib(int param_1)

{
  int iVar1;
  int iVar2;
  iVar2 = 0;
  for (; 1 < param_1; param_1 = param_1 + -2) {
    iVar1 = (*_fib)(param_1 + -1);
    iVar2 = iVar2 + iVar1;
  }
  return param_1 + iVar2;
}

