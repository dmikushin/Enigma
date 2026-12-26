void __stdcall entry()

{
  undefined8 uVar1;
  ulong uVar2;
  uint uVar3;
  undefined8 *extraout_RDX;
  undefined8 *puVar4;
  code *unaff_RBX;
  code **ppcVar5;
  long lVar6;
  ulong uVar7;
  code *pcVar8;
  code *pcVar9;
  ulong unaff_R12;
  long unaff_R13;
  ulong unaff_retaddr;
  code *local_8;
  lVar6 = 0;
  local_8 = main;
  puVar4 = (undefined8 *)&local_0x8;
  ppcVar5 = &local_8;
  pcVar9 = (code *)0x4042ea;
  do {
    *(long *)((long)ppcVar5 + -8) = unaff_R13;
    *(long *)((long)ppcVar5 + -0x10) = lVar6;
    uVar1 = *puVar4;
    *(undefined8 **)((long)ppcVar5 + -0x20) = puVar4;
    *(undefined8 *)((long)ppcVar5 + -0x30) = 0x4bee02;
    func_0x4bec23(puVar4 + (long)(int)unaff_retaddr + 1,uVar1);
    uVar7 = unaff_retaddr & 0xffffffff;
    uVar2 = *(ulong *)((long)ppcVar5 + -0x20);
    uVar1 = *(undefined8 *)((long)ppcVar5 + -0x10);
    *(undefined8 *)((long)ppcVar5 + -8) = *(undefined8 *)((long)ppcVar5 + -8);
    *(ulong *)((long)ppcVar5 + -0x10) = unaff_R12;
    *(undefined8 *)((long)ppcVar5 + -0x18) = uVar1;
    *(code **)((long)ppcVar5 + -0x20) = unaff_RBX;
    *(code **)((long)ppcVar5 + -0x28) = func_0x4bedb2;
    lVar6 = (long)(int)unaff_retaddr;
    unaff_R13 = uVar2 + 8 + lVar6 * 8;
    *(undefined8 *)((long)ppcVar5 + -0x30) = 0x4bedcf;
    func_0x4bed94();
    *(undefined8 *)((long)ppcVar5 + -0x30) = 0x4bedd9;
    unaff_retaddr = uVar2;
    uVar3 = (*pcVar9)(uVar7,uVar2,unaff_R13);
    pcVar8 = (code *)(ulong)uVar3;
    *(code **)((long)ppcVar5 + -0x30) = func_0x4bede0;
    func_0x400130();
    puVar4 = extraout_RDX;
    unaff_RBX = pcVar9;
    ppcVar5 = (code **)((long)ppcVar5 + -0x28);
    pcVar9 = pcVar8;
    unaff_R12 = uVar2;
  } while( true );
}


/* WARNING: Removing unreachable block (ram,0x004bed7a) */
/* WARNING: Removing unreachable block (ram,0x004bed5d) */
void __stdcall func_0x4bec23(long param_1, char *param_2)

{
  long lVar1;
  char cVar2;
  ulong uVar3;
  ulong *puVar4;
  long lVar5;
  undefined4 *puVar6;
  byte bVar7;
  undefined4 local_150;
  byte local_14a [18];
  ulong local_138 [6];
  undefined8 local_108;
  long local_e0;
  long local_d8;
  long local_d0;
  long local_c8;
  undefined8 local_b8;
  long local_80;
  undefined8 local_70;
  char *local_40;
  long local_38;
  bVar7 = 0;
  puVar4 = local_138;
  for (lVar5 = 0x4c; lVar5 != 0; lVar5 = lVar5 + -1) {
    *(undefined4 *)puVar4 = 0;
    puVar4 = (ulong *)((long)puVar4 + 4);
  }
  lVar5 = 0;
  do {
    lVar1 = lVar5 * 8;
    lVar5 = lVar5 + 1;
  } while (*(long *)(param_1 + lVar1) != 0);
  puRam0000000000713788 = (ulong *)(param_1 + lVar5 * 8);
  for (puVar4 = puRam0000000000713788; uVar3 = *puVar4, uVar3 != 0; puVar4 = puVar4 + 2) {
    if (uVar3 < 0x26) {
      local_138[uVar3] = puVar4[1];
    }
  }
  uRam00000000007137e8 = local_b8;
  if (local_38 != 0) {
    lRam0000000000713fa0 = local_38;
  }
  uRam00000000007137b0 = local_108;
  pcRam0000000000713640 = param_2;
  pcRam0000000000713648 = param_2;
  if ((param_2 == (char *)0x0) && 
         (param_2 = local_40, pcRam0000000000713640 = local_40, pcRam0000000000713648 = local_40,
         local_40 == (char *)0x0)) {
    param_2 = "";
    pcRam0000000000713640 = param_2;
    pcRam0000000000713648 = param_2;
  }
  while( true ) {
    cVar2 = *param_2;
    param_2 = param_2 + 1;
    if (cVar2 == '\0') break;
    if (cVar2 == '/') {
      pcRam0000000000713648 = param_2;
    }
  }
  lRam0000000000713620 = param_1;
  func_0x4d62b5(local_138);
  func_0x4bec22(local_70);
  if (((local_e0 != local_d8) || (local_d0 != local_c8)) || (local_80 != 0)) {
    puVar6 = &local_150;
    for (lVar5 = 6; lVar5 != 0; lVar5 = lVar5 + -1) {
      *puVar6 = 0;
      puVar6 = puVar6 + (ulong)bVar7 * -2 + 1;
    }
    local_14a[2] = 1;
    local_14a[3] = 0;
    local_14a[4] = 0;
    local_14a[5] = 0;
    local_14a[10] = 2;
    local_14a[0xb] = 0;
    local_14a[0xc] = 0;
    local_14a[0xd] = 0;
    syscall();
    lVar5 = 0;
    do {
      if ((local_14a[lVar5 * 8] & 0x20) != 0) {
        syscall();
      }
      lVar5 = lVar5 + 1;
    } while (lVar5 != 3);
    uRam0000000000713782 = 1;
  }
  return;
}

void __stdcall func_0x4bed94()

{
  undefined8 *puVar1;
  func_0x400120();
  for (puVar1 = (undefined8 *)0x711fe0; puVar1 < (undefined8 *)0x711fe0; puVar1 = puVar1 + 1) {
    (*(code *)*puVar1)();
  }
  return;
}


/* WARNING: Removing unreachable block (ram,0x0040016d) */
/* WARNING: Removing unreachable block (ram,0x00400177) */
void __stdcall func_0x400130(undefined4 param_1)

{
  func_0x4bf206();
  func_0x4bf207();
  func_0x4d9612();
  func_0x4d6437(param_1);
  return;
}

void __stdcall func_0x4bf206()

{
  return;
}

void __stdcall func_0x4bf207()

{
  undefined8 *puVar1;
  puVar1 = (undefined8 *)0x711fe0;
  while ((undefined8 *)0x711fe0 < puVar1) {
    puVar1 = puVar1 + -1;
    (*(code *)*puVar1)();
  }
  func_0x4d9856();
  return;
}

void __stdcall func_0x4d9612()

{
  long *plVar1;
  long lVar2;
  plVar1 = (long *)func_0x4cfc86();
  for (lVar2 = *plVar1; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x70)) {
    func_0x4d95c4(lVar2);
  }
  func_0x4d95c4(uRam0000000000712300);
  func_0x4d95c4(uRam0000000000712308);
  func_0x4d95c4(uRam00000000007122f8);
  return;
}

void __stdcall func_0x4d6437()

{
  syscall();
  do {
    syscall();
  } while( true );
}

undefined1  [16] __stdcall func_0x4cfc86()

{
  undefined8 in_RAX;
  undefined1 auVar1 [16];
  func_0x4d357d(0x713738);
  auVar1._8_8_ = in_RAX;
  auVar1._0_8_ = 0x713698;
  return auVar1;
}

void __stdcall func_0x4d95c4(long param_1)

{
  if (param_1 == 0) {
    return;
  }
  if (-1 < *(int *)(param_1 + 0x8c)) {
    func_0x4ce882();
  }
  if (*(long *)(param_1 + 0x28) != *(long *)(param_1 + 0x38)) {
    (**(code **)(param_1 + 0x48))(param_1,0,0);
  }
  if (*(long *)(param_1 + 8) != *(long *)(param_1 + 0x10)) {
                    /* WARNING: Could not recover jumptable at 0x004d960d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(param_1 + 0x50))(param_1,*(long *)(param_1 + 8) - *(long *)(param_1 + 0x10),1);
    return;
  }
  return;
}


/* WARNING: Removing unreachable block (ram,0x004ce90d) */
undefined1  [16] __stdcall func_0x4ce882(ulong param_1, undefined8 param_2, ulong param_3)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined8 uVar6;
  long *in_FS_OFFSET;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  uVar2 = *(uint *)(*in_FS_OFFSET + 0x30);
  if ((*(uint *)(param_1 + 0x8c) & 0xbfffffff) == uVar2) {
    uVar6 = 0;
  }
  else {
    puVar1 = (uint *)(param_1 + 0x8c);
    LOCK();
    uVar3 = *(uint *)(param_1 + 0x8c);
    if (uVar3 == 0) {
      *(uint *)(param_1 + 0x8c) = uVar2;
      uVar3 = 0;
    }
    UNLOCK();
    if (uVar3 != 0) {
code_0x4ce8d1:
      LOCK();
      uVar3 = *puVar1;
      if (uVar3 == 0) {
        *puVar1 = uVar2 | 0x40000000;
        uVar3 = 0;
      }
      UNLOCK();
      if (uVar3 == 0) {
        auVar7._8_8_ = param_1;
        auVar7._0_8_ = 1;
        return auVar7;
      }
      uVar5 = uVar3 | 0x40000000;
      param_1 = (ulong)uVar5;
      if ((uVar3 >> 0x1e & 1) == 0) goto code_0x4ce919;
      goto code_0x4ce8f9;
    }
    uVar6 = 1;
    param_3 = param_1;
  }
  auVar8._8_8_ = param_3;
  auVar8._0_8_ = uVar6;
  return auVar8;
  
code_0x4ce919:
  LOCK();
  uVar4 = *puVar1;
  if (uVar3 == uVar4) {
    *puVar1 = uVar5;
    uVar4 = uVar3;
  }
  UNLOCK();
  if (uVar4 == uVar3) {
code_0x4ce8f9:
    param_1 = (ulong)(int)uVar5;
    syscall();
  }
  goto code_0x4ce8d1;
}


/* WARNING: Removing unreachable block (ram,0x004d3609) */
void __stdcall func_0x4d357d(int *param_1)

{
  char cVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  cVar1 = cRam0000000000713783;
  if (cRam0000000000713783 != '\0') {
    LOCK();
    iVar3 = *param_1;
    if (iVar3 == 0) {
      *param_1 = -0x7fffffff;
      iVar3 = 0;
    }
    UNLOCK();
    if (cVar1 < '\0') {
      cRam0000000000713783 = '\0';
    }
    if (iVar3 != 0) {
      iVar4 = 10;
      while( true ) {
        if (iVar3 < 0) {
          iVar3 = iVar3 + 0x7fffffff;
        }
        LOCK();
        iVar2 = *param_1;
        if (iVar3 == iVar2) {
          *param_1 = iVar3 + -0x7fffffff;
          iVar2 = iVar3;
        }
        UNLOCK();
        if (iVar3 == iVar2) break;
        iVar4 = iVar4 + -1;
        iVar3 = iVar2;
        if (iVar4 == 0) {
          LOCK();
          iVar3 = *param_1;
          *param_1 = *param_1 + 1;
          UNLOCK();
          iVar3 = iVar3 + 1;
          do {
            iVar4 = iVar3;
            if (iVar3 < 0) {
              syscall();
              iVar4 = iVar3 + 0x7fffffff;
            }
            LOCK();
            iVar3 = *param_1;
            if (iVar4 == iVar3) {
              *param_1 = iVar4 + -0x80000000;
              iVar3 = iVar4;
            }
            UNLOCK();
          } while (iVar4 != iVar3);
          return;
        }
      }
    }
  }
  return;
}

undefined8 __stdcall func_0x4d9856()

{
  undefined8 in_RAX;
  func_0x4001d0();
  return in_RAX;
}


/* WARNING: Removing unreachable block (ram,0x00400206) */
/* WARNING: Removing unreachable block (ram,0x00400210) */
/* WARNING: Removing unreachable block (ram,0x0040023a) */
void __stdcall func_0x4001d0()

{
  if (cRam0000000000712360 != '\0') {
    return;
  }
  func_0x400160();
  cRam0000000000712360 = 1;
  return;
}


/* WARNING: Removing unreachable block (ram,0x0040016d) */
/* WARNING: Removing unreachable block (ram,0x00400177) */
void __stdcall func_0x400160()

{
  return;
}

undefined8 __stdcall func_0x400120()

{
  undefined8 in_RAX;
  func_0x400260();
  func_0x403870();
  return in_RAX;
}


/* WARNING: Removing unreachable block (ram,0x0040026a) */
void __stdcall func_0x400260()

{
  func_0x400190();
  return;
}

void __stdcall func_0x403870()

{
  code *pcVar1;
  long lVar2;
  if (pcRam0000000000711fe0 != (code *)0xffffffffffffffff) {
    lVar2 = 0x711fe0;
    pcVar1 = pcRam0000000000711fe0;
    do {
      (*pcVar1)();
      pcVar1 = *(code **)(lVar2 + -8);
      lVar2 = lVar2 + -8;
    } while (pcVar1 != (code *)0xffffffffffffffff);
    return;
  }
  return;
}


/* WARNING: Removing unreachable block (ram,0x004001af) */
/* WARNING: Removing unreachable block (ram,0x004001b9) */
void __stdcall func_0x400190()

{
  return;
}


/* WARNING: Removing unreachable block (ram,0x004d62fe) */
void __stdcall func_0x4d62b5(long param_1)

{
  bool bVar1;
  int iVar2;
  int *piVar3;
  long lVar4;
  int *piVar5;
  int *piVar6;
  ulong uVar7;
  ulong uVar8;
  undefined8 uVar9;
  long lVar10;
  uVar8 = (ulong)uRam0000000000712344;
  bVar1 = false;
  lVar4 = 0;
  piVar3 = *(int **)(param_1 + 0x18);
  piVar5 = (int *)0x0;
  for (lVar10 = *(long *)(param_1 + 0x28); lVar10 != 0; lVar10 = lVar10 + -1) {
    iVar2 = *piVar3;
    piVar6 = piVar5;
    if (iVar2 == 6) {
      lVar4 = (long)*(int **)(param_1 + 0x18) - *(long *)(piVar3 + 4);
    }
    else if ((((iVar2 != 2) && (piVar6 = piVar3, iVar2 != 7)) && 
                 (piVar6 = piVar5, iVar2 == 0x6474e551)) && 
                ((uVar7 = *(ulong *)(piVar3 + 10), (uVar8 & 0xffffffff) < uVar7 && 
                     (bVar1 = true, uVar8 = uVar7, 0x800000 < uVar7)))) {
      uVar8 = 0x800000;
    }
    piVar3 = (int *)((long)piVar3 + *(long *)(param_1 + 0x20));
    piVar5 = piVar6;
  }
  if (bVar1) {
    uRam0000000000712344 = (uint)uVar8;
  }
  if (piVar5 != (int *)0x0) {
    uRam0000000000713150 = *(undefined8 *)(piVar5 + 8);
    lRam0000000000713148 = lVar4 + *(long *)(piVar5 + 4);
    uRam0000000000713790 = 0x713140;
    lRam0000000000713158 = *(long *)(piVar5 + 10);
    uRam00000000007137a8 = 1;
    uRam0000000000713160 = *(ulong *)(piVar5 + 0xc);
  }
  lRam0000000000713168 =
       (-(lRam0000000000713148 + lRam0000000000713158) & uRam0000000000713160 - 1) +
           lRam0000000000713158;
  if (uRam0000000000713160 < 8) {
    uRam0000000000713160 = 8;
  }
  uVar9 = 0x713180;
  uRam00000000007137a0 = uRam0000000000713160;
  uRam0000000000713798 = lRam0000000000713168 + 0xdf + uRam0000000000713160 & 0xfffffffffffffff8;
  uVar7 = uRam0000000000713160;
  if (0x150 < uRam0000000000713798) {
    uVar8 = 0xffffffffffffffff;
    uVar7 = 3;
    lRam0000000000713158 = 0x4d641d;
    syscall();
    uVar9 = 9;
  }
  lVar10 = lRam0000000000713158;
  lRam0000000000713158 = lRam0000000000713168;
  uVar9 = func_0x4d623c(uVar9,uRam0000000000713798,uVar7,lVar10,uVar8,0);
  iVar2 = func_0x4d61d6(uVar9);
  if (iVar2 < 0) {
    do {
                    /* WARNING: Do nothing block with infinite loop */
    } while( true );
  }
  return;
}

void __stdcall func_0x4bec22()

{
  return;
}

undefined1  [16] __stdcall
func_0x4d623c(long *param_1, undefined8 param_2, undefined8 param_3, undefined8 param_4)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  ulong uVar3;
  long *plVar4;
  undefined1 auVar5 [16];
  uVar3 = -uRam00000000007137a0 & (long)param_1 + uRam0000000000713798 + -200;
  plVar4 = param_1;
  for (puVar2 = uRam0000000000713790; plVar4 = plVar4 + 1, puVar2 != (undefined8 *)0x0;
      puVar2 = (undefined8 *)*puVar2) {
    uVar1 = puVar2[1];
    *plVar4 = uVar3 - puVar2[5];
    func_0x4d321f(uVar3 - puVar2[5],uVar1,puVar2[2]);
  }
  *param_1 = uRam00000000007137a8;
  *(long **)(uVar3 + 8) = param_1;
  auVar5._8_8_ = param_4;
  auVar5._0_8_ = uVar3;
  return auVar5;
}

undefined8 __stdcall func_0x4d61d6(long param_1)

{
  int iVar1;
  undefined8 uVar2;
  *(long *)param_1 = param_1;
  iVar1 = func_0x4d8758();
  uVar2 = 0xffffffff;
  if (-1 < iVar1) {
    if (iVar1 == 0) {
      uRam0000000000713780 = 1;
    }
    *(undefined4 *)(param_1 + 0x38) = 1;
    syscall();
    *(undefined4 *)(param_1 + 0x30) = 0xda;
    *(long *)(param_1 + 0x88) = param_1 + 0x88;
    uVar2 = lRam0000000000713fa0;
    *(undefined8 *)(param_1 + 0xa8) = 0x7137b8;
    *(long *)(param_1 + 0x10) = param_1;
    *(long *)(param_1 + 0x18) = param_1;
    *(undefined8 *)(param_1 + 0x20) = uVar2;
    uVar2 = 0;
  }
  return uVar2;
}

undefined8 __stdcall func_0x4d8758()

{
  syscall();
  return 0x9e;
}

undefined8 * __stdcall func_0x4d321f(undefined8 *param_1, undefined8 *param_2, ulong param_3)

{
  undefined8 *puVar1;
  ulong uVar2;
  uint uVar3;
  puVar1 = param_1;
  if (7 < param_3) {
    for (; ((ulong)param_1 & 7) != 0; param_1 = (undefined8 *)((long)param_1 + 1)) {
      *(undefined1 *)param_1 = *(undefined1 *)param_2;
      param_3 = param_3 - 1;
      param_2 = (undefined8 *)((long)param_2 + 1);
    }
  }
  for (uVar2 = param_3 >> 3; uVar2 != 0; uVar2 = uVar2 - 1) {
    *param_1 = *param_2;
    param_2 = param_2 + 1;
    param_1 = param_1 + 1;
  }
  uVar3 = (uint)param_3 & 7;
  if ((param_3 & 7) != 0) {
    do {
      *(undefined1 *)param_1 = *(undefined1 *)param_2;
      uVar3 = uVar3 - 1;
      param_2 = (undefined8 *)((long)param_2 + 1);
      param_1 = (undefined8 *)((long)param_1 + 1);
    } while (uVar3 != 0);
  }
  return puVar1;
}

ulong __stdcall func_0x400290(ulong param_1)

{
  int *piVar1;
  if (param_1 < 0xfffffffffffff001) {
    return param_1;
  }
  piVar1 = (int *)func_0x4bf1be();
  *piVar1 = -(int)param_1;
  return 0xffffffffffffffff;
}

long __stdcall func_0x4002d0(ulong param_1, ulong param_2)

{
  long lVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  int iVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  undefined4 *puVar8;
  ulong uVar9;
  if ((param_2 == 0) || 
         (auVar2._8_8_ = 0, auVar2._0_8_ = param_1, auVar3._8_8_ = 0, auVar3._0_8_ = param_2,
         SUB168(auVar2 * auVar3,8) == 0)) {
    param_1 = param_1 * param_2;
    lVar5 = func_0x4c0959(param_1);
    if (lVar5 != 0) {
      if ((iRam0000000000713fc4 == 0) && (iVar4 = func_0x4c0b57(lVar5), iVar4 != 0)) {
        return lVar5;
      }
      if (0xfff < param_1) {
        lVar6 = lVar5 + param_1;
        uVar9 = (ulong)((uint)lVar6 & 0xfff);
code_0x400340:
        lVar6 = func_0x4d3276(lVar6 - uVar9,0);
        param_1 = lVar6 - lVar5;
        if (0xfff < param_1) {
          lVar1 = lVar6 + -0x1000;
          lVar7 = 0x1000 - lVar6;
          do {
            uVar9 = lVar6 + lVar7;
            if (*(long *)(lVar6 + -8) != 0 || *(long *)(lVar6 + -0x10) != 0) goto code_0x400340;
            lVar6 = lVar6 + -0x10;
          } while (lVar1 != lVar6);
          uVar9 = 0;
          goto code_0x400340;
        }
      }
      lVar5 = func_0x4d3276(lVar5,0,param_1);
      return lVar5;
    }
  }
  else {
    puVar8 = (undefined4 *)func_0x4bf1be();
    *puVar8 = 0xc;
  }
  return 0;
}

ulong * __stdcall func_0x4003c0(ulong *param_1, byte param_2, ulong param_3)

{
  ulong uVar1;
  uint uVar2;
  ulong *puVar3;
  uVar2 = (uint)param_2;
  for (; ((ulong)param_1 & 7) != 0; param_1 = (ulong *)((long)param_1 + 1)) {
    if (param_3 == 0) {
      return (ulong *)0x0;
    }
    if ((byte)*param_1 == uVar2) goto code_0x400453;
    param_3 = param_3 - 1;
  }
  if (param_3 != 0) {
    if (((byte)*param_1 != uVar2) && (7 < param_3)) {
      do {
        uVar1 = *param_1 ^ (long)(int)uVar2 * 0x101010101010101;
        if ((~uVar1 & uVar1 + 0xfefefefefefefeff & 0x8080808080808080) != 0) goto code_0x400453;
        param_3 = param_3 - 8;
        param_1 = param_1 + 1;
      } while (7 < param_3);
      if (param_3 == 0) {
        return (ulong *)0x0;
      }
    }
code_0x400453:
    puVar3 = (ulong *)((long)param_1 + param_3);
    do {
      if ((byte)*param_1 == uVar2) {
        return param_1;
      }
      param_1 = (ulong *)((long)param_1 + 1);
    } while (param_1 != puVar3);
  }
  return (ulong *)0x0;
}

int __stdcall func_0x400490(long param_1, long param_2, long param_3)

{
  long lVar1;
  lVar1 = 0;
  if (param_3 == 0) {
    return 0;
  }
  do {
    if (*(byte *)(param_1 + lVar1) != *(byte *)(param_2 + lVar1)) {
      return (uint)*(byte *)(param_1 + lVar1) - (uint)*(byte *)(param_2 + lVar1);
    }
    lVar1 = lVar1 + 1;
  } while (lVar1 != param_3);
  return 0;
}

char * __stdcall func_0x4004d0(long param_1, char param_2, long param_3)

{
  char *pcVar1;
  char *pcVar2;
  pcVar1 = (char *)(param_1 + -1 + param_3);
  do {
    pcVar2 = pcVar1;
    if (pcVar2 == (char *)(param_1 + -1)) {
      return (char *)0x0;
    }
    pcVar1 = pcVar2 + -1;
  } while (*pcVar2 != param_2);
  return pcVar2;
}

void __stdcall func_0x400500(ulong *param_1, ulong *param_2)

{
  char cVar1;
  ulong uVar2;
  ulong uVar3;
  if ((((uint)param_1 ^ (uint)param_2) & 7) == 0) {
    for (; ((ulong)param_2 & 7) != 0; param_2 = (ulong *)((long)param_2 + 1)) {
      uVar2 = *param_2;
      *(char *)param_1 = (char)uVar2;
      if ((char)uVar2 == '\0') {
        return;
      }
      param_1 = (ulong *)((long)param_1 + 1);
    }
    uVar2 = *param_2;
    uVar3 = uVar2 + 0xfefefefefefefeff & ~uVar2;
    while ((uVar3 & 0x8080808080808080) == 0) {
      param_2 = param_2 + 1;
      *param_1 = uVar2;
      param_1 = param_1 + 1;
      uVar2 = *param_2;
      uVar3 = uVar2 + 0xfefefefefefefeff & ~uVar2;
    }
  }
  uVar2 = *param_2;
  *(char *)param_1 = (char)uVar2;
  if ((char)uVar2 != '\0') {
    do {
      cVar1 = *(char *)((long)param_2 + 1);
      param_2 = (ulong *)((long)param_2 + 1);
      param_1 = (ulong *)((long)param_1 + 1);
      *(char *)param_1 = cVar1;
    } while (cVar1 != '\0');
    return;
  }
  return;
}

ulong * __stdcall func_0x4005b0(ulong *param_1, ulong *param_2, ulong param_3)

{
  ulong uVar1;
  if ((((ulong)param_1 ^ (ulong)param_2) & 7) == 0) {
    for (; ((ulong)param_2 & 7) != 0; param_2 = (ulong *)((long)param_2 + 1)) {
      if ((param_3 == 0) || (uVar1 = *param_2, *(char *)param_1 = (char)uVar1, (char)uVar1 == '\0'))
      goto code_0x4005e9;
      param_3 = param_3 - 1;
      param_1 = (ulong *)((long)param_1 + 1);
    }
    if ((param_3 == 0) || ((char)*param_2 == '\0')) goto code_0x4005e9;
    if (7 < param_3) {
      do {
        uVar1 = *param_2;
        if ((uVar1 + 0xfefefefefefefeff & ~uVar1 & 0x8080808080808080) != 0) goto code_0x4005de;
        param_3 = param_3 - 8;
        *param_1 = uVar1;
        param_2 = param_2 + 1;
        param_1 = param_1 + 1;
      } while (7 < param_3);
      goto code_0x4005bf;
    }
  }
  else {
code_0x4005bf:
    if (param_3 == 0) goto code_0x4005e9;
  }
code_0x4005de:
  do {
    uVar1 = *param_2;
    *(char *)param_1 = (char)uVar1;
    if ((char)uVar1 == '\0') break;
    param_2 = (ulong *)((long)param_2 + 1);
    param_1 = (ulong *)((long)param_1 + 1);
    param_3 = param_3 - 1;
  } while (param_3 != 0);
code_0x4005e9:
  func_0x4d3276(param_1,0);
  return param_1;
}

int __stdcall func_0x400690(char *param_1, char *param_2)

{
  int iVar1;
  int iVar2;
  char cVar3;
  cVar3 = *param_1;
  do {
    if ((cVar3 == '\0') || (*param_2 == '\0')) goto code_0x4006da;
    if (*param_2 != cVar3) {
      iVar1 = func_0x4d60cc();
      iVar2 = func_0x4d60cc(*param_2);
      if (iVar1 != iVar2) {
        cVar3 = *param_1;
code_0x4006da:
        iVar1 = func_0x4d60cc(cVar3);
        iVar2 = func_0x4d60cc(*param_2);
        return iVar1 - iVar2;
      }
    }
    cVar3 = param_1[1];
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while( true );
}

char * __stdcall func_0x400700(char *param_1, undefined8 param_2)

{
  char cVar1;
  int iVar2;
  undefined8 uVar3;
  uVar3 = func_0x4009f0(param_2);
  cVar1 = *param_1;
  while( true ) {
    if (cVar1 == '\0') {
      return (char *)0x0;
    }
    iVar2 = func_0x400a70(param_1,param_2,uVar3);
    if (iVar2 == 0) break;
    param_1 = param_1 + 1;
    cVar1 = *param_1;
  }
  return param_1;
}

long __stdcall func_0x400750(long param_1, undefined8 param_2)

{
  long lVar1;
  lVar1 = func_0x4009f0();
  func_0x4008d0(param_1 + lVar1,param_2);
  return param_1;
}

char * __stdcall func_0x400780(undefined8 param_1, char param_2)

{
  char *pcVar1;
  pcVar1 = (char *)func_0x4007a0();
  if (*pcVar1 != param_2) {
    pcVar1 = (char *)0x0;
  }
  return pcVar1;
}

ulong * __stdcall func_0x4007a0(ulong *param_1, uint param_2)

{
  ulong uVar1;
  byte bVar2;
  long lVar3;
  ulong uVar4;
  param_2 = param_2 & 0xff;
  if (param_2 == 0) {
    lVar3 = func_0x4009f0();
    return (ulong *)((long)param_1 + lVar3);
  }
  while( true ) {
    if (((ulong)param_1 & 7) == 0) {
      uVar1 = *param_1;
      uVar4 = (long)(int)param_2 * 0x101010101010101 ^ uVar1;
      if (((uVar1 + 0xfefefefefefefeff & ~uVar1 | ~uVar4 & uVar4 + 0xfefefefefefefeff) &
              0x8080808080808080) != 0) goto code_0x400870;
      do {
        uVar1 = param_1[1];
        param_1 = param_1 + 1;
        uVar4 = uVar1 ^ (long)(int)param_2 * 0x101010101010101;
      } while (((uVar1 + 0xfefefefefefefeff & ~uVar1 | ~uVar4 & uVar4 + 0xfefefefefefefeff) &
                   0x8080808080808080) == 0);
      bVar2 = (byte)*param_1;
      while ((bVar2 != 0 && (bVar2 != param_2))) {
        param_1 = (ulong *)((long)param_1 + 1);
code_0x400870:
        bVar2 = (byte)*param_1;
      }
      return param_1;
    }
    if ((byte)*param_1 == 0) break;
    if ((byte)*param_1 == param_2) {
      return param_1;
    }
    param_1 = (ulong *)((long)param_1 + 1);
  }
  return param_1;
}

int __stdcall func_0x400890(byte *param_1, byte *param_2)

{
  byte *pbVar1;
  long lVar2;
  uint uVar3;
  byte bVar4;
  bVar4 = *param_1;
  uVar3 = (uint)*param_2;
  lVar2 = 1;
  if (*param_2 == bVar4) {
    do {
      if (bVar4 == 0) {
        return -uVar3;
      }
      bVar4 = param_1[lVar2];
      pbVar1 = param_2 + lVar2;
      uVar3 = (uint)*pbVar1;
      lVar2 = lVar2 + 1;
    } while (bVar4 == *pbVar1);
  }
  return bVar4 - uVar3;
}

undefined8 __stdcall func_0x4008d0(undefined8 param_1)

{
  func_0x400500();
  return param_1;
}

long __stdcall func_0x4008e0(byte *param_1, byte *param_2)

{
  byte bVar1;
  byte bVar2;
  long lVar3;
  byte *pbVar4;
  byte bVar5;
  ulong local_38 [5];
  if ((*param_2 == 0) || (param_2[1] == 0)) {
    lVar3 = func_0x4007a0(param_1);
    lVar3 = lVar3 - (long)param_1;
  }
  else {
    func_0x4d3276(local_38,0,0x20);
    bVar5 = *param_2;
    while (bVar5 != 0) {
      param_2 = param_2 + 1;
      bVar1 = bVar5 & 0x3f;
      bVar2 = bVar5 >> 6;
      bVar5 = *param_2;
      local_38[bVar2] = local_38[bVar2] | 1L << bVar1;
    }
    bVar5 = *param_1;
    pbVar4 = param_1;
    if (bVar5 != 0) {
      do {
        if ((local_38[bVar5 >> 6] >> (bVar5 & 0x3f) & 1) != 0) break;
        bVar5 = pbVar4[1];
        pbVar4 = pbVar4 + 1;
      } while (bVar5 != 0);
      return (long)pbVar4 - (long)param_1;
    }
    lVar3 = 0;
  }
  return lVar3;
}

undefined8 __stdcall func_0x4009a0(undefined8 param_1)

{
  long lVar1;
  long lVar2;
  undefined8 uVar3;
  lVar1 = func_0x4009f0();
  lVar2 = func_0x4c0959(lVar1 + 1);
  if (lVar2 != 0) {
    uVar3 = func_0x4d321f(lVar2,param_1,lVar1 + 1);
    return uVar3;
  }
  return 0;
}

long __stdcall func_0x4009f0(ulong *param_1)

{
  ulong *puVar1;
  ulong *puVar2;
  ulong uVar3;
  puVar2 = param_1;
  while( true ) {
    if (((ulong)puVar2 & 7) == 0) {
      uVar3 = ~*puVar2 & *puVar2 + 0xfefefefefefefeff;
      while ((uVar3 & 0x8080808080808080) == 0) {
        puVar1 = puVar2 + 1;
        puVar2 = puVar2 + 1;
        uVar3 = ~*puVar1 & *puVar1 + 0xfefefefefefefeff;
      }
      for (; (char)*puVar2 != '\0'; puVar2 = (ulong *)((long)puVar2 + 1)) {
      }
      return (long)puVar2 - (long)param_1;
    }
    if ((char)*puVar2 == '\0') break;
    puVar2 = (ulong *)((long)puVar2 + 1);
  }
  return (long)puVar2 - (long)param_1;
}

int __stdcall func_0x400a70(char *param_1, char *param_2, long param_3)

{
  char cVar1;
  int iVar2;
  int iVar3;
  char cVar4;
  char *pcVar5;
  if (param_3 == 0) {
    return 0;
  }
  cVar4 = *param_1;
  if (cVar4 != '\0') {
    cVar1 = *param_2;
    if ((param_3 != 1) && (pcVar5 = param_2 + param_3 + -1, cVar1 != '\0')) {
      do {
        if (cVar4 != cVar1) {
          iVar2 = func_0x4d60cc();
          iVar3 = func_0x4d60cc(*param_2);
          if (iVar2 != iVar3) {
            cVar4 = *param_1;
            break;
          }
        }
        cVar4 = param_1[1];
        param_1 = param_1 + 1;
        param_2 = param_2 + 1;
        if (((cVar4 == '\0') || (cVar1 = *param_2, param_2 == pcVar5)) || (cVar1 == '\0')) break;
      } while( true );
    }
  }
  iVar2 = func_0x4d60cc(cVar4);
  iVar3 = func_0x4d60cc(*param_2);
  return iVar2 - iVar3;
}

int __stdcall func_0x400b20(byte *param_1, byte *param_2, long param_3)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  uint uVar6;
  bool bVar7;
  iVar4 = 0;
  if (param_3 != 0) {
    bVar1 = *param_1;
    bVar2 = *param_2;
    uVar6 = (uint)bVar2;
    uVar3 = (uint)bVar2;
    if (bVar1 == 0) {
code_0x400b88:
      uVar6 = uVar3;
      uVar3 = 0;
    }
    else if ((param_3 == 1 || bVar2 == 0) || (lVar5 = 1, bVar1 != bVar2)) {
      uVar3 = (uint)bVar1;
    }
    else {
      do {
        bVar1 = param_1[lVar5];
        bVar2 = param_2[lVar5];
        uVar6 = (uint)bVar2;
        uVar3 = uVar6;
        if (bVar1 == 0) goto code_0x400b88;
        bVar7 = param_3 + -1 != lVar5;
        lVar5 = lVar5 + 1;
      } while ((bVar2 != 0 && bVar1 == bVar2) && bVar7);
      uVar3 = (uint)bVar1;
    }
    iVar4 = uVar3 - uVar6;
  }
  return iVar4;
}

undefined8 __stdcall func_0x400ba0(undefined8 param_1)

{
  func_0x4005b0();
  return param_1;
}

long __stdcall func_0x400bb0(undefined8 param_1)

{
  long lVar1;
  long lVar2;
  lVar1 = func_0x400bf0();
  lVar2 = func_0x4c0959(lVar1 + 1);
  if (lVar2 != 0) {
    func_0x4d321f(lVar2,param_1,lVar1);
    *(undefined1 *)(lVar2 + lVar1) = 0;
  }
  return lVar2;
}

long __stdcall func_0x400bf0(long param_1, long param_2)

{
  long lVar1;
  lVar1 = func_0x4003c0(param_1,0,param_2);
  if (lVar1 != 0) {
    param_2 = lVar1 - param_1;
  }
  return param_2;
}

char * __stdcall func_0x400c20(long param_1)

{
  long lVar1;
  char *pcVar2;
  lVar1 = func_0x4008e0();
  pcVar2 = (char *)(lVar1 + param_1);
  if (*pcVar2 == '\0') {
    pcVar2 = (char *)0x0;
  }
  return pcVar2;
}

void __stdcall func_0x400c40(undefined8 param_1, undefined4 param_2)

{
  long lVar1;
  lVar1 = func_0x4009f0();
  func_0x4004d0(param_1,param_2,lVar1 + 1);
  return;
}

long __stdcall func_0x400c70(long *param_1)

{
  long lVar1;
  long lVar2;
  char *pcVar3;
  char *pcVar4;
  lVar1 = *param_1;
  if (lVar1 != 0) {
    lVar2 = func_0x4008e0(lVar1);
    pcVar4 = (char *)0x0;
    pcVar3 = (char *)(lVar2 + lVar1);
    if (*pcVar3 != '\0') {
      *pcVar3 = '\0';
      pcVar4 = pcVar3 + 1;
    }
    *param_1 = (long)pcVar4;
  }
  return lVar1;
}

