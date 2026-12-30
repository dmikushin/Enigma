
void entry(void)

{
  func_0xc8c();
  return;
}


/* WARNING: Removing unreachable block (ram,0x00000cc8) */

void func_0xc8c(undefined8 param_1)

{
  code *UNRECOVERED_JUMPTABLE;
  undefined8 local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined8 local_18;
  
  local_28 = 0;
  local_18 = 0;
  local_20 = 0;
  local_38 = 0;
  local_40 = 0;
  local_30 = 0;
  UNRECOVERED_JUMPTABLE = (code *)__libc_init(param_1,0,func_0x1184,&local_40);
  if (UNRECOVERED_JUMPTABLE == (code *)0x0) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x00000cf0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*UNRECOVERED_JUMPTABLE)();
  return;
}


void __libc_init(void)

{
  __libc_init();
  return;
}


void func_0xce4(code *UNRECOVERED_JUMPTABLE)

{
  if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00000cf0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*UNRECOVERED_JUMPTABLE)();
    return;
  }
  return;
}


void func_0xcf8(undefined8 param_1)

{
  __cxa_atexit(0xce4,param_1,_edata);
  return;
}


void func_0xd14(void)

{
  __register_atfork();
  return;
}


/* WARNING: Removing unreachable block (ram,0x00000d4c) */
/* WARNING: Removing unreachable block (ram,0x00000d50) */

void func_0xd24(void)

{
  return;
}


void _INIT_0(void)

{
  long lVar1;
  long lVar2;
  undefined8 local_50;
  undefined6 local_48;
  undefined2 local_42;
  undefined6 local_40;
  undefined8 local_3a;
  long local_28;
  
  lVar1 = tpidr_el0;
  local_28 = *(long *)(lVar1 + 0x28);
  lVar2 = ptrace(0,0,1,0);
  if (lVar2 < 0) {
    local_48 = 0x636574656420;
    local_50 = 0x7265676775626544;
    local_3a = 0xabf979ff02074;
    local_42 = 0x6574;
    local_40 = 0x697845202e64;
    syscall(0x40,1,&local_50,0x1d);
    syscall(0x5e,1);
  }
  lVar2 = getenv(0x8e4);
  if (lVar2 != 0) {
    syscall(0x5e,2);
  }
  if (*(long *)(lVar1 + 0x28) == local_28) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


void func_0xe24(void)

{
  long lVar1;
  undefined1 local_48 [32];
  long local_28;
  
  lVar1 = tpidr_el0;
  local_28 = *(long *)(lVar1 + 0x28);
  write(1,0x8b8,0xf);
  __read_chk(0,local_48,0x300,0x20);
  write(1,0x8cf,0xd);
  if (*(long *)(lVar1 + 0x28) == local_28) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


void func_0xea8(void)

{
  long lVar1;
  size_t sVar2;
  uint uVar3;
  void *pvVar4;
  ulong uVar5;
  size_t local_48;
  uint local_3c;
  long local_38;
  
  lVar1 = tpidr_el0;
  local_38 = *(long *)(lVar1 + 0x28);
  write(1,0x8f3,5);
  uVar3 = scanf("%d",&local_3c);
  uVar5 = (ulong)uVar3;
  if (local_3c < 8) {
    write(1,0x8dd,6);
    uVar3 = scanf("%zu",&local_48);
    sVar2 = local_48;
    uVar5 = (ulong)uVar3;
    if (0xfffffffffffffaff < local_48 - 0x501) {
      pvVar4 = malloc(local_48);
      *(void **)((long)(int)local_3c * 8 + 0x9830) = pvVar4;
      *(size_t *)((long)(int)local_3c * 8 + 0x9870) = sVar2;
      write(1,0x8c8,6);
      uVar5 = __read_chk(0,*(undefined8 *)((long)(int)local_3c * 8 + 0x9830),local_48,
                         0xffffffffffffffff);
    }
  }
  if (*(long *)(lVar1 + 0x28) == local_38) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail(uVar5);
}


void func_0xfa4(void)

{
  long lVar1;
  uint local_2c;
  long local_28;
  
  lVar1 = tpidr_el0;
  local_28 = *(long *)(lVar1 + 0x28);
  write(1,0x8f3,5);
  scanf("%d",&local_2c);
  if (local_2c < 8) {
    free(*(void **)((ulong)local_2c * 8 + 0x9830));
  }
  if (*(long *)(lVar1 + 0x28) == local_28) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


void func_0x1024(void)

{
  long lVar1;
  uint uVar2;
  ulong uVar3;
  long lVar4;
  uint local_2c;
  long local_28;
  
  lVar1 = tpidr_el0;
  local_28 = *(long *)(lVar1 + 0x28);
  write(1,0x8f3,5);
  uVar2 = scanf("%d",&local_2c);
  uVar3 = (ulong)uVar2;
  if ((local_2c < 8) && (lVar4 = *(long *)((ulong)local_2c * 8 + 0x9830), lVar4 != 0)) {
    uVar3 = __write_chk(1,lVar4,*(undefined8 *)((ulong)local_2c * 8 + 0x9870),0xffffffffffffffff);
  }
  if (*(long *)(lVar1 + 0x28) == local_28) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail(uVar3);
}


void func_0x10bc(void)

{
  long lVar1;
  uint uVar2;
  ulong uVar3;
  uint local_2c;
  long local_28;
  
  lVar1 = tpidr_el0;
  local_28 = *(long *)(lVar1 + 0x28);
  write(1,0x8f3,5);
  uVar2 = scanf("%d",&local_2c);
  uVar3 = (ulong)uVar2;
  if ((local_2c < 8) && (*(long *)((ulong)local_2c * 8 + 0x9830) != 0)) {
    write(1,0x8c8,6);
    uVar3 = __read_chk(0,*(undefined8 *)((long)(int)local_2c * 8 + 0x9830),
                       *(undefined8 *)((long)(int)local_2c * 8 + 0x9870),0xffffffffffffffff);
  }
  if (*(long *)(lVar1 + 0x28) == local_28) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail(uVar3);
}


undefined8 func_0x1184(void)

{
  long lVar1;
  int iVar2;
  long lVar3;
  int local_114;
  undefined8 local_110;
  ulong *local_108;
  ulong local_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 local_e8;
  undefined8 local_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  undefined8 local_c8;
  undefined8 local_c0;
  undefined8 local_b8;
  undefined8 local_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  long local_78;
  
  lVar1 = tpidr_el0;
  local_78 = *(long *)(lVar1 + 0x28);
  setvbuf(pvRam0000000000012068,(char *)0x0,2,0);
  setvbuf(pvRam0000000000012078,(char *)0x0,2,0);
  local_b8 = 0xd601000015;
  local_c0 = 0x7fff000000000006;
  local_a8 = 0xde01000015;
  local_b0 = 0x7fff000000000006;
  local_98 = 0xe201000015;
  local_a0 = 0x7fff000000000006;
  local_88 = 6;
  local_90 = 0x7fff000000000006;
  local_f8 = 0x3f01000015;
  local_100 = 0x20;
  local_e8 = 0x4001000015;
  local_f0 = 0x7fff000000000006;
  local_110 = 0x10;
  local_d8 = 0x3801000015;
  local_e0 = 0x7fff000000000006;
  local_c8 = 0x5e01000015;
  local_d0 = 0x7fff000000000006;
  local_108 = &local_100;
  prctl(0x26,1,0,0,0);
  syscall(0x115,1,0,&local_110);
  write(1,0x8ff,0x49);
  write(1,0x8f9,2);
  iVar2 = scanf("%d",&local_114);
  while (iVar2 == 1) {
    if (local_114 < 4) {
      if (local_114 == 1) {
        local_110 = 0x300;
        write(1,0x8b8,0xf);
        __read_chk(0,&local_100,local_110,0x20);
        write(1,0x8cf,0xd);
      }
      else if (local_114 == 2) {
        func_0xea8();
      }
      else if (local_114 == 3) {
        write(1,0x8f3,5);
        scanf("%d",&local_100);
        if ((uint)local_100 < 8) {
          free(*(void **)((local_100 & 0xffffffff) * 8 + 0x9830));
        }
      }
    }
    else if (local_114 == 4) {
      write(1,0x8f3,5);
      scanf("%d",&local_100);
      if (((uint)local_100 < 8) &&
         (lVar3 = *(long *)((local_100 & 0xffffffff) * 8 + 0x9830), lVar3 != 0)) {
        __write_chk(1,lVar3,*(undefined8 *)((local_100 & 0xffffffff) * 8 + 0x9870),
                    0xffffffffffffffff);
      }
    }
    else if (local_114 == 5) {
      write(1,0x8f3,5);
      scanf("%d",&local_100);
      if (((uint)local_100 < 8) && (*(long *)((local_100 & 0xffffffff) * 8 + 0x9830) != 0)) {
        write(1,0x8c8,6);
        __read_chk(0,*(undefined8 *)((long)(int)(uint)local_100 * 8 + 0x9830),
                   *(undefined8 *)((long)(int)(uint)local_100 * 8 + 0x9870),0xffffffffffffffff);
      }
    }
    else if (local_114 == 6) {
      syscall(0x5e,0);
    }
    write(1,0x8ff,0x49);
    write(1,0x8f9,2);
    iVar2 = scanf("%d",&local_114);
  }
  if (*(long *)(lVar1 + 0x28) == local_78) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


void func_0x14b0(void)

{
  (*(code *)0x0)();
  return;
}


void __cxa_atexit(void)

{
  __cxa_atexit();
  return;
}


void __register_atfork(void)

{
  __register_atfork();
  return;
}


void ptrace(__ptrace_request param_1)

{
  ptrace(param_1);
  return;
}


void syscall(long param_1)

{
  syscall(param_1);
  return;
}


void getenv(char *param_1)

{
  getenv(param_1);
  return;
}


void __stack_chk_fail(void)

{
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
  return;
}


void write(int param_1,void *param_2,size_t param_3)

{
  write(param_1,param_2,param_3);
  return;
}


void __read_chk(int param_1,void *param_2,ulong param_3,ulong param_4)

{
  __read_chk(param_1,param_2,param_3,param_4);
  return;
}


int scanf(char *param_1,...)

{
  int iVar1;
  
  iVar1 = scanf(param_1);
  return iVar1;
}


void * malloc(size_t param_1)

{
  void *pvVar1;
  
  pvVar1 = malloc(param_1);
  return pvVar1;
}


void free(void *param_1)

{
  free(param_1);
  return;
}


void __write_chk(int param_1,void *param_2,ulong param_3,ulong param_4)

{
  __write_chk(param_1,param_2,param_3,param_4);
  return;
}


int setvbuf(void *param_1,char *param_2,int param_3,size_t param_4)

{
  int iVar1;
  
  iVar1 = setvbuf(param_1,param_2,param_3,param_4);
  return iVar1;
}


int prctl(int param_1)

{
  int iVar1;
  
  iVar1 = prctl(param_1);
  return iVar1;
}

