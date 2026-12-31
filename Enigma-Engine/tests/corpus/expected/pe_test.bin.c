
void entry(void)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  double dVar4;
  char acStack_138 [280];
  
  uVar1 = GetModuleFileNameA((void *)0x0,acStack_138,0x104);
  while( true ) {
    LOCK();
    iVar2 = iRam0000000140005000;
    if (iRam0000000140005000 == 0) {
      iRam0000000140005000 = 1;
      iVar2 = 0;
    }
    UNLOCK();
    if (iVar2 == 0) break;
    Sleep(1000);
  }
  if (uVar1 != 0) {
    iVar2 = func_0x14000102e(acStack_138,uVar1);
    iVar3 = func_0x140001000(uVar1);
    dVar4 = (double)func_0x140001062(0x140002000,3);
                    /* WARNING: Subroutine does not return */
    ExitProcess((int)dVar4 + iVar2 + iVar3);
  }
  uVar1 = GetLastError();
                    /* WARNING: Subroutine does not return */
  ExitProcess(uVar1);
}


longlong func_0x14000102e(byte *param_1,uint param_2)

{
  longlong lVar1;
  byte *pbVar2;
  
  if (param_2 == 0) {
    lVar1 = 0;
  }
  else {
    pbVar2 = param_1 + param_2;
    lVar1 = 0;
    do {
      lVar1 = (ulonglong)*param_1 + lVar1 * 0x1f;
      param_1 = param_1 + 1;
    } while (param_1 != pbVar2);
  }
  return lVar1;
}


int func_0x140001000(int param_1)

{
  int iVar1;
  
  if (1 < param_1) {
    iVar1 = func_0x140001000(param_1 + -1);
    param_1 = func_0x140001000(param_1 + -2);
    param_1 = iVar1 + param_1;
  }
  return param_1;
}


double func_0x140001062(double *param_1,int param_2)

{
  double *pdVar1;
  double dVar2;
  
  if (param_2 < 1) {
    dVar2 = 0.0;
    if (param_2 == 0) {
      return 0.0;
    }
  }
  else {
    pdVar1 = param_1 + param_2;
    dVar2 = 0.0;
    do {
      dVar2 = dVar2 + *param_1;
      param_1 = param_1 + 1;
    } while (param_1 != pdVar1);
  }
  return dVar2 / (double)param_2;
}

