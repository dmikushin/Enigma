/* Floating arguments in XMM0..XMM7, numbered independently of the integer ones. */
double floats(double a, float b, double c, int n) { return a * b + c / n; }
float one_float(float a, float b) { return a * b + 1.5f; }
double int_between(double a, long i, double b) { return a * i - b; }
void _start(void) { for (;;); }
