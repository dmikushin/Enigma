// Source of onefunc.elf, the input of tests/test_decompile_analysis.cpp: an image
// that holds a few functions at chosen addresses, one-byte stubs for their callees
// and nothing else, so nothing is mapped behind the last instruction. Rebuild with
//   clang++ -std=c++20 -O1 -g -fPIC -fcf-protection=none -c onefunc.cpp -o onefunc.o
//   ld -e 0 -z noseparate-code -T onefunc.ld onefunc.o -o onefunc.elf
#define AT(name) __attribute__((section(".text." name)))

// Callees are a name and a RET without debug information.
asm(".section .text.stubs,\"ax\",@progbits\n"
    ".irp name, _ZN4Sink3putEPKci, strlen, report, stop, __stack_chk_fail\n"
    ".globl \\name\n.type \\name,@function\n\\name: ret\n.size \\name, 1\n"
    ".endr\n.text\n");

struct Node {
    int id;
    Node *next;
    char name[16];
    static bool find(Node *head, unsigned key, const char *text);
};

struct Sink {
    static void put(const char *text, int count);
};

extern "C" {
unsigned long strlen(const char *);
void report(const char *, int);
void stop();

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

// On the list of functions that do not return. The test drops its symbol-table
// function, so only the debug information names it.
AT("panic") __attribute__((naked)) void panic() { asm("ret"); }

// The debug information says (void); the code reads RDI.
AT("untyped") __attribute__((naked)) void untyped() { asm("movl (%rdi), %eax; ret"); }
}

// A position-independent jump table (JMP through a register) with tail calls behind it.
AT("pick") void pick(int kind) {
    switch (kind) {
    case 0: return Sink::put("a", 7);
    case 1: return report("second case", 1);
    case 2: return Sink::put("bc", 9);
    case 3: return report("fourth case", 5);
    case 4: return Sink::put("def", 2);
    case 5: return report("sixth case", 3);
    }
}

// A static member with a pointer to a structure, a const pointer and a bool result.
AT("find") bool Node::find(Node *head, unsigned key, const char *text) {
    for (; head; head = head->next)
        if ((unsigned)head->id == key && head->name[0] == *text) return true;
    return false;
}
