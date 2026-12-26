ushort __stdcall entry(undefined8 param_1, undefined8 param_2)

{
  int iVar1;
  int iVar3;
  int in_XMM0_Dc;
  int iVar4;
  int in_XMM0_Dd;
  int iVar5;
  undefined1 auVar2 [16];
  uint uVar6;
  int in_XMM1_Dc;
  int in_XMM1_Dd;
  char in_XMM2_Ba;
  char in_XMM2_Bb;
  char in_XMM2_Bc;
  char in_XMM2_Bd;
  char in_XMM2_Be;
  char in_XMM2_Bf;
  char in_XMM2_Bg;
  char in_XMM2_Bh;
  char in_XMM2_Bi;
  char in_XMM2_Bj;
  char in_XMM2_Bk;
  char in_XMM2_Bl;
  char in_XMM2_Bm;
  char in_XMM2_Bn;
  char in_XMM2_Bo;
  char in_XMM2_Bp;
  undefined1 in_XMM3 [16];
  undefined1 in_XMM4 [16];
  iVar1 = (int)param_1 + (int)param_2;
  iVar3 = (int)((ulong)param_1 >> 0x20) + (int)((ulong)param_2 >> 0x20);
  iVar4 = in_XMM0_Dc + in_XMM1_Dc;
  iVar5 = in_XMM0_Dd + in_XMM1_Dd;
  auVar2[0] = (char)iVar1 - in_XMM2_Ba;
  auVar2[1] = (char)((uint)iVar1 >> 8) - in_XMM2_Bb;
  auVar2[2] = (char)((uint)iVar1 >> 0x10) - in_XMM2_Bc;
  auVar2[3] = (char)((uint)iVar1 >> 0x18) - in_XMM2_Bd;
  auVar2[4] = (char)iVar3 - in_XMM2_Be;
  auVar2[5] = (char)((uint)iVar3 >> 8) - in_XMM2_Bf;
  auVar2[6] = (char)((uint)iVar3 >> 0x10) - in_XMM2_Bg;
  auVar2[7] = (char)((uint)iVar3 >> 0x18) - in_XMM2_Bh;
  auVar2[8] = (char)iVar4 - in_XMM2_Bi;
  auVar2[9] = (char)((uint)iVar4 >> 8) - in_XMM2_Bj;
  auVar2[10] = (char)((uint)iVar4 >> 0x10) - in_XMM2_Bk;
  auVar2[0xb] = (char)((uint)iVar4 >> 0x18) - in_XMM2_Bl;
  auVar2[0xc] = (char)iVar5 - in_XMM2_Bm;
  auVar2[0xd] = (char)((uint)iVar5 >> 8) - in_XMM2_Bn;
  auVar2[0xe] = (char)((uint)iVar5 >> 0x10) - in_XMM2_Bo;
  auVar2[0xf] = (char)((uint)iVar5 >> 0x18) - in_XMM2_Bp;
  auVar2 = auVar2 & in_XMM3 | in_XMM4;
  uVar6 = auVar2._12_4_;
  return (ushort)(SUB161(auVar2 >> 7,0) & 1) | (ushort)(SUB161(auVar2 >> 0xf,0) & 1) << 1 |
             (ushort)(SUB161(auVar2 >> 0x17,0) & 1) << 2 |
             (ushort)(SUB161(auVar2 >> 0x1f,0) & 1) << 3 |
             (ushort)(SUB161(auVar2 >> 0x27,0) & 1) << 4 |
             (ushort)(SUB161(auVar2 >> 0x2f,0) & 1) << 5 |
             (ushort)(SUB161(auVar2 >> 0x37,0) & 1) << 6 |
             (ushort)(SUB161(auVar2 >> 0x3f,0) & 1) << 7 |
             (ushort)(SUB161(auVar2 >> 0x47,0) & 1) << 8 |
             (ushort)(SUB161(auVar2 >> 0x4f,0) & 1) << 9 |
             (ushort)(SUB161(auVar2 >> 0x57,0) & 1) << 10 |
             (ushort)(SUB161(auVar2 >> 0x5f,0) & 1) << 0xb |
             (ushort)((byte)(uVar6 >> 7) & 1) << 0xc | (ushort)((byte)(uVar6 >> 0xf) & 1) << 0xd |
             (ushort)((byte)(uVar6 >> 0x17) & 1) << 0xe | (ushort)(byte)(auVar2[0xf] >> 7) << 0xf;
}

