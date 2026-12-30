
void entry(void)

{
  func_0xc8c();
  return;
}


/* WARNING: Removing unreachable block (ram,0x00000cc8) */

void func_0xc8c(undefined8 param_1)

{
  code *UNRECOVERED_JUMPTABLE;
  undefined8 uStack_40;
  undefined8 uStack_38;
  undefined8 uStack_30;
  undefined8 uStack_28;
  undefined8 uStack_20;
  undefined8 uStack_18;
  
  uStack_28 = 0;
  uStack_18 = 0;
  uStack_20 = 0;
  uStack_38 = 0;
  uStack_40 = 0;
  uStack_30 = 0;
  UNRECOVERED_JUMPTABLE = (code *)__libc_init(param_1,0,func_0x1184,&uStack_40);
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
  char *pcVar3;
  undefined8 uStack_50;
  undefined6 uStack_48;
  undefined2 uStack_42;
  undefined6 uStack_40;
  undefined8 uStack_3a;
  long lStack_28;
  
  lVar1 = tpidr_el0;
  lStack_28 = *(long *)(lVar1 + 0x28);
  lVar2 = ptrace(0,0,1,0);
  if (lVar2 < 0) {
    uStack_48 = 0x636574656420;
    uStack_50 = 0x7265676775626544;
    uStack_3a = 0xabf979ff02074;
    uStack_42 = 0x6574;
    uStack_40 = 0x697845202e64;
    syscall(0x40,1,&uStack_50,0x1d);
    syscall(0x5e,1);
  }
  pcVar3 = getenv("LD_PRELOAD");
  if (pcVar3 != (char *)0x0) {
    syscall(0x5e,2);
  }
  if (*(long *)(lVar1 + 0x28) == lStack_28) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


void func_0xe24(void)

{
  long lVar1;
  undefined1 auStack_48 [32];
  long lStack_28;
  
  lVar1 = tpidr_el0;
  lStack_28 = *(long *)(lVar1 + 0x28);
  write(1,(void *)0x8b8,0xf);
  __read_chk(0,auStack_48,0x300,0x20);
  write(1,(void *)0x8cf,0xd);
  if (*(long *)(lVar1 + 0x28) == lStack_28) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


ulong func_0xea8(void)

{
  long lVar1;
  size_t sVar2;
  uint uVar3;
  void *pvVar4;
  ulong uVar5;
  size_t sStack_48;
  uint uStack_3c;
  long lStack_38;
  
  lVar1 = tpidr_el0;
  lStack_38 = *(long *)(lVar1 + 0x28);
  write(1,(void *)0x8f3,5);
  uVar3 = scanf("%d",&uStack_3c);
  uVar5 = (ulong)uVar3;
  if (uStack_3c < 8) {
    write(1,(void *)0x8dd,6);
    uVar3 = scanf("%zu",&sStack_48);
    sVar2 = sStack_48;
    uVar5 = (ulong)uVar3;
    if (0xfffffffffffffaff < sStack_48 - 0x501) {
      pvVar4 = malloc(sStack_48);
      *(void **)((long)(int)uStack_3c * 8 + 0x9830) = pvVar4;
      *(size_t *)((long)(int)uStack_3c * 8 + 0x9870) = sVar2;
      write(1,(void *)0x8c8,6);
      uVar5 = __read_chk(0,*(void **)((long)(int)uStack_3c * 8 + 0x9830),sStack_48,
                         0xffffffffffffffff);
    }
  }
  if (*(long *)(lVar1 + 0x28) == lStack_38) {
    return uVar5;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


void func_0xfa4(void)

{
  long lVar1;
  uint uStack_2c;
  long lStack_28;
  
  lVar1 = tpidr_el0;
  lStack_28 = *(long *)(lVar1 + 0x28);
  write(1,(void *)0x8f3,5);
  scanf("%d",&uStack_2c);
  if (uStack_2c < 8) {
    free(*(void **)((ulong)uStack_2c * 8 + 0x9830));
  }
  if (*(long *)(lVar1 + 0x28) == lStack_28) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


ulong func_0x1024(void)

{
  long lVar1;
  uint uVar2;
  ulong uVar3;
  void *pvVar4;
  uint uStack_2c;
  long lStack_28;
  
  lVar1 = tpidr_el0;
  lStack_28 = *(long *)(lVar1 + 0x28);
  write(1,(void *)0x8f3,5);
  uVar2 = scanf("%d",&uStack_2c);
  uVar3 = (ulong)uVar2;
  if ((uStack_2c < 8) && (pvVar4 = *(void **)((ulong)uStack_2c * 8 + 0x9830), pvVar4 != (void *)0x0)
     ) {
    uVar3 = __write_chk(1,pvVar4,*(ulong *)((ulong)uStack_2c * 8 + 0x9870),0xffffffffffffffff);
  }
  if (*(long *)(lVar1 + 0x28) == lStack_28) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


ulong func_0x10bc(void)

{
  long lVar1;
  uint uVar2;
  ulong uVar3;
  uint uStack_2c;
  long lStack_28;
  
  lVar1 = tpidr_el0;
  lStack_28 = *(long *)(lVar1 + 0x28);
  write(1,(void *)0x8f3,5);
  uVar2 = scanf("%d",&uStack_2c);
  uVar3 = (ulong)uVar2;
  if ((uStack_2c < 8) && (*(long *)((ulong)uStack_2c * 8 + 0x9830) != 0)) {
    write(1,(void *)0x8c8,6);
    uVar3 = __read_chk(0,*(void **)((long)(int)uStack_2c * 8 + 0x9830),
                       *(ulong *)((long)(int)uStack_2c * 8 + 0x9870),0xffffffffffffffff);
  }
  if (*(long *)(lVar1 + 0x28) == lStack_28) {
    return uVar3;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


undefined8 func_0x1184(void)

{
  long lVar1;
  int iVar2;
  void *pvVar3;
  int iStack_114;
  ulong uStack_110;
  ulong *puStack_108;
  ulong uStack_100;
  undefined8 uStack_f8;
  undefined8 uStack_f0;
  undefined8 uStack_e8;
  undefined8 uStack_e0;
  undefined8 uStack_d8;
  undefined8 uStack_d0;
  undefined8 uStack_c8;
  undefined8 uStack_c0;
  undefined8 uStack_b8;
  undefined8 uStack_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  long lStack_78;
  
  lVar1 = tpidr_el0;
  lStack_78 = *(long *)(lVar1 + 0x28);
  setvbuf(pvRam0000000000012068,(char *)0x0,2,0);
  setvbuf(pvRam0000000000012078,(char *)0x0,2,0);
  uStack_b8 = 0xd601000015;
  uStack_c0 = 0x7fff000000000006;
  uStack_a8 = 0xde01000015;
  uStack_b0 = 0x7fff000000000006;
  uStack_98 = 0xe201000015;
  uStack_a0 = 0x7fff000000000006;
  uStack_88 = 6;
  uStack_90 = 0x7fff000000000006;
  uStack_f8 = 0x3f01000015;
  uStack_100 = 0x20;
  uStack_e8 = 0x4001000015;
  uStack_f0 = 0x7fff000000000006;
  uStack_110 = 0x10;
  uStack_d8 = 0x3801000015;
  uStack_e0 = 0x7fff000000000006;
  uStack_c8 = 0x5e01000015;
  uStack_d0 = 0x7fff000000000006;
  puStack_108 = &uStack_100;
  prctl(0x26,1,0,0,0);
  syscall(0x115,1,0,&uStack_110);
  write(1,(void *)0x8ff,0x49);
  write(1,(void *)0x8f9,2);
  iVar2 = scanf("%d",&iStack_114);
  while (iVar2 == 1) {
    if (iStack_114 < 4) {
      if (iStack_114 == 1) {
        uStack_110 = 0x300;
        write(1,(void *)0x8b8,0xf);
        __read_chk(0,&uStack_100,uStack_110,0x20);
        write(1,(void *)0x8cf,0xd);
      }
      else if (iStack_114 == 2) {
        func_0xea8();
      }
      else if (iStack_114 == 3) {
        write(1,(void *)0x8f3,5);
        scanf("%d",&uStack_100);
        if ((uint)uStack_100 < 8) {
          free(*(void **)((uStack_100 & 0xffffffff) * 8 + 0x9830));
        }
      }
    }
    else if (iStack_114 == 4) {
      write(1,(void *)0x8f3,5);
      scanf("%d",&uStack_100);
      if (((uint)uStack_100 < 8) &&
         (pvVar3 = *(void **)((uStack_100 & 0xffffffff) * 8 + 0x9830), pvVar3 != (void *)0x0)) {
        __write_chk(1,pvVar3,*(ulong *)((uStack_100 & 0xffffffff) * 8 + 0x9870),0xffffffffffffffff);
      }
    }
    else if (iStack_114 == 5) {
      write(1,(void *)0x8f3,5);
      scanf("%d",&uStack_100);
      if (((uint)uStack_100 < 8) && (*(long *)((uStack_100 & 0xffffffff) * 8 + 0x9830) != 0)) {
        write(1,(void *)0x8c8,6);
        __read_chk(0,*(void **)((long)(int)(uint)uStack_100 * 8 + 0x9830),
                   *(ulong *)((long)(int)(uint)uStack_100 * 8 + 0x9870),0xffffffffffffffff);
      }
    }
    else if (iStack_114 == 6) {
      syscall(0x5e,0);
    }
    write(1,(void *)0x8ff,0x49);
    write(1,(void *)0x8f9,2);
    iVar2 = scanf("%d",&iStack_114);
  }
  if (*(long *)(lVar1 + 0x28) == lStack_78) {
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


long ptrace(__ptrace_request __request,...)

{
  long lVar1;
  
  lVar1 = ptrace(__request);
  return lVar1;
}


long syscall(long __sysno,...)

{
  long lVar1;
  
  lVar1 = syscall(__sysno);
  return lVar1;
}


char * getenv(char *__name)

{
  char *pcVar1;
  
  pcVar1 = getenv(__name);
  return pcVar1;
}


void __stack_chk_fail(void)

{
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
  return;
}


ssize_t write(int __fd,void *__buf,size_t __n)

{
  ssize_t sVar1;
  
  sVar1 = write(__fd,__buf,__n);
  return sVar1;
}


long __read_chk(int param_1,void *param_2,ulong param_3,ulong param_4)

{
  long lVar1;
  
  lVar1 = __read_chk(param_1,param_2,param_3,param_4);
  return lVar1;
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


long __write_chk(int param_1,void *param_2,ulong param_3,ulong param_4)

{
  long lVar1;
  
  lVar1 = __write_chk(param_1,param_2,param_3,param_4);
  return lVar1;
}


int setvbuf(void *param_1,char *param_2,int param_3,size_t param_4)

{
  int iVar1;
  
  iVar1 = setvbuf(param_1,param_2,param_3,param_4);
  return iVar1;
}


int prctl(int __option,...)

{
  int iVar1;
  
  iVar1 = prctl(__option);
  return iVar1;
}

