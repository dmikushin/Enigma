/* Source of tests/corpus/pe_test.bin, the input of the golden pe_test.bin.c.
 * The binary is checked in, so the golden does not depend on the local compiler. It was built with
 *   x86_64-w64-mingw32-gcc -O1 -s -nostdlib -Wl,--no-insert-timestamp -Wl,-e,start \
 *       -o tests/corpus/pe_test.bin tests/data/pe_test.c -lkernel32
 * A new binary needs a new golden: tests/regenerate_corpus.py. */
#include <windows.h>

static volatile LONG started;

__declspec(noinline) static int fib(int n)
{
    return n < 2 ? n : fib(n - 1) + fib(n - 2);
}

__declspec(noinline) static unsigned long long checksum(const unsigned char *data, unsigned size)
{
    unsigned long long sum = 0;
    for (unsigned i = 0; i < size; i++)
        sum = sum * 31 + data[i];
    return sum;
}

__declspec(noinline) static double mean(const double *values, int count)
{
    double sum = 0;
    for (int i = 0; i < count; i++)
        sum += values[i];
    return count ? sum / count : 0;
}

void start(void)
{
    static const double values[] = {1, 2, 4};
    char path[260];
    DWORD size = GetModuleFileNameA(NULL, path, sizeof path);
    while (InterlockedCompareExchange(&started, 1, 0))
        Sleep(1000);
    if (size == 0)
        ExitProcess(GetLastError());
    ExitProcess((UINT)(checksum((unsigned char *)path, size) + fib((int)size) + (int)mean(values, 3)));
}
