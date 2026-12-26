/* Input of the repeated calls test: functions with names of the C library, to
   which the engine applies the signatures it knows. */
typedef unsigned long size_t;

size_t strlen(const char *text)
{
    size_t n = 0;
    while (text[n]) n++;
    return n;
}

void *malloc(size_t size)
{
    static char pool[4096];
    static size_t used;
    void *result = pool + used;
    used += size;
    return used > sizeof pool ? 0 : result;
}

char *_strdup(const char *text)
{
    size_t n = strlen(text) + 1;
    char *copy = malloc(n);
    if (copy)
        for (size_t i = 0; i < n; i++) copy[i] = text[i];
    return copy;
}
