/* Integer and pointer arguments: registers RDI..R9, then the stack. */
long six_ints(int a, long b, unsigned c, short d, long *e, unsigned char f)
{
    *e = b + c;
    return a * b + c - d + f;
}
long eight_ints(long a, long b, long c, long d, long e, long f, long g, long h)
{
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h;
}
void no_result(int *p, int v) { p[0] = v; p[1] = v + 1; }
void _start(void) { for (;;); }
