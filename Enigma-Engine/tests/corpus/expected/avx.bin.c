undefined8 __stdcall entry(undefined8 param_1, undefined8 param_2)

{
  undefined1 auVar1 [16];
  undefined4 in_XMM1_Dc;
  undefined4 in_XMM1_Dd;
  undefined1 in_XMM3 [16];
  undefined4 local_28;
  auVar1._8_4_ = in_XMM1_Dc;
  auVar1._0_8_ = param_2;
  auVar1._12_4_ = in_XMM1_Dd;
  vsubps_avx(auVar1,in_XMM3);
  return local_28 << 0x20 | local_28;
}

