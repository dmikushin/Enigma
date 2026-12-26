void entry()

{
  int iVar1;
  DWORD DVar2;
  int iVar3;
  double dVar4;
  undefined1 local_138 [280];
  iVar1 = GetModuleFileNameA(0,local_138,0x104);
  while( true ) {
    LOCK();
    iVar3 = iRam0000000140005000;
    if (iRam0000000140005000 == 0) {
      iRam0000000140005000 = 1;
      iVar3 = 0;
    }
    UNLOCK();
    if (iVar3 == 0) break;
    Sleep(1000);
  }
  if (iVar1 == 0) {
    DVar2 = GetLastError();
    ExitProcess(DVar2);
  }
  iVar3 = func_0x14000102e(local_138,iVar1);
  iVar1 = main(iVar1);
  dVar4 = (double)func_0x140001062(0x140002000,3);
  DVar2 = (int)dVar4 + iVar3 + iVar1;
  ExitProcess();
  Sleep(DVar2);
  return;
}

longlong func_0x14000102e(byte *param_1, uint param_2)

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

int main(int param_1)

{
  int iVar1;
  if (1 < param_1) {
    iVar1 = main(param_1 + -1);
    param_1 = main(param_1 + -2);
    param_1 = iVar1 + param_1;
  }
  return param_1;
}

double func_0x140001062(double *param_1, int param_2)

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

