// Source of onefunc.elf, the input of tests/test_decompile_analysis.cpp: an image
// that holds a few functions at chosen addresses, one-byte stubs for their callees
// and nothing else, so nothing is mapped behind the last instruction. Rebuild with
//   clang++ -std=c++20 -O1 -g -fPIC -fcf-protection=none -c onefunc.cpp -o onefunc.o
//   ld -e 0 -z noseparate-code -T onefunc.ld onefunc.o -o onefunc.elf
#define AT(name) __attribute__((section(".text." name)))
#define STUB AT("stubs") __attribute__((naked, used))

struct Node {
    int id;
    Node *next;
    char name[16];
    static bool find(Node *head, unsigned key, const char *text);
};

extern "C" {
STUB unsigned long strlen(const char *) { asm("ret"); }
STUB void report(const char *, int) { asm("ret"); }
STUB void stop() { asm("ret"); }
STUB void __stack_chk_fail() { asm("ret"); }

// Integer and double arguments, a double result.
AT("scale") double scale(int count, double factor) { return count * factor; }

// The end of the image: a call that does not return is the last instruction.
AT("last") int checked(int value) {
    if (value > 3) return value * 2;
    stop();
    __builtin_unreachable();
}

// A string argument, a library callee, and a void result although RAX is set.
AT("greet") void greet(const char *who) {
    report("hello from greet", (int)strlen(who));
}

// The debug information says (void); the code reads RDI.
AT("untyped") __attribute__((naked)) void untyped() { asm("movl (%rdi), %eax; ret"); }
}

// A static member with a pointer to a structure, a const pointer and a bool result.
AT("find") bool Node::find(Node *head, unsigned key, const char *text) {
    for (; head; head = head->next)
        if ((unsigned)head->id == key && head->name[0] == *text) return true;
    return false;
}
