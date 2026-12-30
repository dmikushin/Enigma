/* A table of pointers in writable data: what a program looks like depends on the byte order
   and the pointer size of its target. */
int one(void) { return 1; }
int two(void) { return 2; }
int three(void) { return 3; }
int four(void) { return 4; }
int (*table[])(void) = {one, two, three, four};
int _start(int i) { return table[i & 3](); }
