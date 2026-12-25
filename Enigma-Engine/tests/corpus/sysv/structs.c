/* Structures returned in RAX:RDX, in RAX and XMM0, and through a hidden pointer. */
struct pair { long a, b; };
struct mixed { long a; double b; };
struct big { long a, b, c, d; };
struct pair ret_pair(long a, long b) { return (struct pair){ a + b, a - b }; }
struct mixed ret_mixed(long a, double b) { return (struct mixed){ a + 1, b * 2 }; }
struct big ret_big(long a, long b) { return (struct big){ a, b, a + b, a - b }; }
void _start(void) { for (;;); }
