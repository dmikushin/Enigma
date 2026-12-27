
double entry(undefined8 param_1,undefined8 param_2,undefined8 param_3,double param_4)

{
  return (double)SUB84((double)CONCAT44(((float)((ulong)param_1 >> 0x20) +
                                        (float)((ulong)param_2 >> 0x20)) *
                                        (float)((ulong)param_3 >> 0x20),
                                        ((float)param_1 + (float)param_2) * (float)param_3) +
                       param_4,0);
}

