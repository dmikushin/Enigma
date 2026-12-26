/* Input of tests/test_pdb_disabled.cpp: a PE file and the PDB it names, "sig.pdb".
     clang --target=x86_64-pc-windows-msvc -O0 -g -gcodeview -c pdb_sig.c -o sig.obj
     lld-link /nodefaultlib /entry:start /subsystem:console /debug /pdb:sig.pdb
         /pdbaltpath:sig.pdb /timestamp:0 /out:sig.exe sig.obj
   sig.exe is stored as pdb_sig.bin, sig.pdb as pdb_sig.pdb.bin. */
int _fltused;
/* Behind the debug record: PdbUniversalAnalyzer used to skip a record near the end. */
__attribute__((section(".xdata$zz"))) const char padding[1024] = {1};
int add(int a, int b) { return a * 3 + b; }
double half(double x) { return x / 2; }
void nothing(void) { add(padding[0], 2); }
int start(void) { nothing(); return (int)half(add(3, 4)); }
