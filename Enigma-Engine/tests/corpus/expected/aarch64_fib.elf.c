ulong __cdecl _start()

{
  long *plVar1;
  ulong uVar2;
  long lVar3;
  long lVar4;
  lRam0000000000220230 = fib(10);
  lVar4 = 0;
  lVar3 = 0;
  do {
    plVar1 = (long *)(lVar4 + 0x2201f0);
    lVar4 = lVar4 + 8;
    lVar3 = *plVar1 + lVar3;
  } while (lVar4 != 0x40);
  uVar2 = lVar3 + lRam0000000000220230;
  if (uVar2 < 0x3e9) {
    uVar2 = 1000;
  }
  return uVar2;
}

long __cdecl fib(ulong param_1)

{
  long lVar1;
  long lVar2;
  lVar2 = 0;
  for (; 1 < param_1; param_1 = param_1 - 2) {
    lVar1 = fib(param_1 - 1);
    lVar2 = lVar2 + lVar1;
  }
  return param_1 + lVar2;
}

