/* Exercises what the changed core files deal with: unions, partial unions, unions behind
   pointers and in arrays, bit-fields, struct copies, string stores, sub-piece chains, switches. */
typedef unsigned long u64; typedef unsigned int u32; typedef unsigned short u16; typedef unsigned char u8;
union num { int i; float f; u8 b[4]; struct { u16 lo, hi; } w; };
union big { u64 q; double d; struct { u32 lo; union num hi; } p; char s[8]; };
struct rec { int tag; union big v; union num arr[4]; struct rec *next; };
struct bits { u32 a:3, b:5, c:9, d:15; int e; };
struct pair { long x, y; };
extern struct rec *lookup(int); extern void sink(void *, u64); extern int cond(int);
struct rec table[8]; struct bits gbits; union big gbig; char text[64];
__attribute__((noinline)) float u_float(struct rec *r) { return r->tag == 1 ? r->v.p.hi.f : r->arr[r->tag & 3].f; }
__attribute__((noinline)) int u_int(struct rec *r, int n) { int s = 0; for (int i = 0; i < n; i++) s += r->arr[i & 3].w.hi + r->v.p.hi.i; return s; }
__attribute__((noinline)) void u_store(struct rec *r, double d, float f) { r->v.d = d; r->arr[2].f = f; r->arr[3].w.lo = (u16)r->tag; }
__attribute__((noinline)) u64 u_byval(union big b) { return b.q ^ (u64)b.p.hi.w.hi; }
__attribute__((noinline)) void b_set(struct bits *p, int x) { p->a = x; p->c = x >> 3; p->d++; if (p->b > 7) p->e = p->c; }
__attribute__((noinline)) int b_get(struct bits *p) { return p->a + p->b * p->c - p->d; }
__attribute__((noinline)) void b_glob(int x) { gbits.b = x; gbits.d = gbits.c; }
__attribute__((noinline)) void s_copy(struct rec *d, struct rec *s) { *d = *s; d->next = s; }
__attribute__((noinline)) void s_text(char *p) { __builtin_strcpy(p, "hello, decompiler"); __builtin_strcpy(text, "global text!"); }
__attribute__((noinline)) struct pair p_ret(long a, long b) { struct pair p = { a * b, a - b }; return p; }
__attribute__((noinline)) int sw(int x, int y) { switch (x) { case 0: return y; case 1: return y * 3; case 2: return y / 7; case 3: return y % 10; case 4: return -y; case 5: return y << 3; case 9: return ~y; default: return cond(y); } }
__attribute__((noinline)) int logic(int a, int b, int c, int d) { int r = 0; while ((a > b && c < d) || (a == c && b != d)) { r += a ^ b; a -= c | 1; if ((d & 3) == 0 || r > 1000) break; d = d * 17 + (b >> 2); } return r; }
__attribute__((noinline)) unsigned __int128_like(u64 a, u32 b) { return (u32)((a * b) >> 32) + (u16)(a >> 16) + (u8)(b >> 24); }
__attribute__((noinline)) int ptrs(struct rec *r) { int n = 0; while (r) { if (r->v.s[0] == 'x') n++; r = r->next; } return n; }
struct rec *lookup(int i) { return &table[i & 7]; }
int cond(int x) { return x > 42; }
void sink(void *p, u64 v) { *(volatile u64 *)p = v; }
int (*fptr)(int) = cond;
__attribute__((noinline)) int indirect(int a) { return fptr(a) + cond(a + 1); }
void _start(void) { struct rec *r = lookup(1); u_store(r, 1.5, 2.5f); b_set(&gbits, u_int(r, 5)); b_glob(b_get(&gbits)); s_copy(lookup(2), r); s_text(text + 20);
  struct pair p = p_ret(r->tag, 7); sink(&gbig, u_byval(r->v) + p.x + p.y + sw(3, 4) + logic(1, 2, 3, 4) + __int128_like(p.x, 3) + ptrs(r) + (int)u_float(r) + indirect(3)); for (;;); }
