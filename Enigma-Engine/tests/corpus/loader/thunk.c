/* A call of an import whose address the code takes, too: ld states the PLT entry as the value of the undefined
   symbol. Nothing but the prototype of atoi tells that caller() passes its parameter on. build.py links this. */
extern int atoi(const char *);
__attribute__((noinline)) int use(int (*f)(const char *)) { return f("2"); }
__attribute__((noinline)) int caller(const char *text) { return atoi(text) + 1; }
void _start(void) { caller("1"); use(atoi); }
