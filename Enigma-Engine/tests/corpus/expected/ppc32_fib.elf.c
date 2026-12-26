void __stdcall _start()

{
  int iVar1;
  int iVar2;
  iVar1 = sum();
  iVar2 = fib(10);
  *piRam10020190 = iVar1 + iVar2 + 9;
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}

undefined4 __stdcall sum()

{
  return 0x6f;
}

int __stdcall fib(uint param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  iVar2 = (param_1 >> 1) + 1;
  iVar3 = 0;
  while (iVar2 = iVar2 + -1, iVar2 != 0) {
    iVar1 = fib(param_1 - 1);
    param_1 = param_1 - 2;
    iVar3 = iVar3 + iVar1;
  }
  return param_1 + iVar3;
}

