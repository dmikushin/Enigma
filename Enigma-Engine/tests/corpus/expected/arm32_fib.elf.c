
void _start(void)

{
  sum();
  fib(10);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


undefined4 sum(void)

{
  return 0x6f;
}


int fib(uint param_1)

{
  int iVar1;
  int iVar2;
  
  iVar2 = 0;
  for (; 1 < param_1; param_1 = param_1 - 2) {
    iVar1 = fib(param_1 - 1);
    iVar2 = iVar2 + iVar1;
  }
  return param_1 + iVar2;
}

