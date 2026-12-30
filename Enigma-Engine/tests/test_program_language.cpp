// The analyzers get the language, the conventions and the stack frames of a program, and find
// with them the references to data that Ghidra finds.
#include <ghidra/AutoAnalysisManager.h>
#include <ghidra/BinaryLoader.h>
#include <ghidra/CompilerSpec.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/Instruction.h>
#include <ghidra/Language.h>
#include <ghidra/Listing.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/RefType.h>
#include <ghidra/Reference.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/StackFrame.h>
#include <ghidra/TaskMonitor.h>

#include <algorithm>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>

using namespace ghidra;

static int passed = 0, total = 0;
static void test(const std::string& name, bool ok) {
    ++total;
    passed += ok;
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
}

static std::string text(const Reference& reference) {
    std::ostringstream line;
    line << std::hex << reference.getFromAddress().getOffset() << " ";
    if (reference.isStackReference()) line << "stack:" << std::dec << reference.getToAddress().getOffset();
    else line << reference.getToAddress().getOffset();
    line << " " << reference.getReferenceType()->getName();
    return line.str();
}

static void testReferences(ProgramDB& program, const std::string& expectedFile) {
    std::set<std::string> expected, found;
    std::ifstream file(expectedFile);
    for (std::string line; std::getline(file, line);) expected.insert(line);
    for (const Reference* reference : program.getReferenceManager()->getAllReferences())
        if (reference->getReferenceType()->isData() && program.getListing()->getInstructionAt(reference->getFromAddress()))
            found.insert(text(*reference));
    test("Ghidra has found references", expected.size() > 10);
    for (const std::string& line : expected) test("Ghidra's reference " + line, found.count(line) != 0);
    for (const std::string& line : found)
        if (!expected.count(line)) test("no reference that Ghidra does not have: " + line, false);
}

static void testLanguage(ProgramDB& program, GenericAddressSpace& ram) {
    Language* language = program.getLanguage();
    test("the language is that of the ID", language && language->getLanguageID().getIdAsString() == "x86:LE:64:default");
    CompilerSpec* spec = program.getCompilerSpec();
    test("there is a compiler spec", spec != nullptr);
    if (!language || !spec) return;
    test("the processor is x86", language->getProcessor().getName() == "x86");
    Register* rsp = language->getRegister("RSP");
    Register* esp = language->getRegister("ESP");
    test("RSP has 8 bytes and is the stack pointer", rsp && rsp->getNumBytes() == 8 && spec->getStackPointer() == rsp);
    test("ESP is a part of RSP", esp && esp->getParentRegister() == rsp);
    test("the program counter is RIP", language->getProgramCounter() && language->getProgramCounter()->getName() == "RIP");
    const PrototypeModel* standard = spec->getDefaultCallingConvention();
    test("the default convention is __stdcall", standard && standard->getName() == "__stdcall");
    test("its parameters on the stack begin at 8", standard && standard->getStackParameterOffset() == 8);
    FunctionManager* functions = program.getFunctionManager();
    test("functions can have __thiscall", functions->getCallingConvention("__thiscall") != nullptr);
    const Instruction* push = program.getListing()->getInstructionAt(Address(&ram, 0x201188));
    test("an instruction has p-code", push && push->hasPcode());
    const Function* start = functions->getFunctionAt(Address(&ram, 0x201188));
    StackFrame* frame = start ? start->getStackFrame() : nullptr;
    test("a function has a stack frame", frame != nullptr);
    test("the frame has local variables", frame && !frame->getLocals().empty() && frame->getLocalSize() == 64);
}

// The decompiler refused all types and data of a program with many namespaces.
static void testManyNamespaces() {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program("namespaces", nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    program.setLanguageID(LanguageID("x86:LE:64:default"));
    program.setCompilerSpecID(CompilerSpecID("gcc"));
    program.setExecutableFormat("ELF");
    constexpr int count = 3000;
    dynamic_cast<DefaultMemory*>(program.getMemory())->createInitializedBlock(".text", Address(&ram, 0x1000), 16LL * count, uint8_t(0xc3))->setExecute(true);
    for (int i = 0; i < count; ++i) {
        const std::string number = std::to_string(i), space = "n" + number;
        const Address entry(&ram, 0x1000 + 16 * i);
        program.getFunctionManager()->createFunction("_ZN" + std::to_string(space.size()) + space + "1fEv", entry,
                                                     AddressSet(entry, entry), SourceType::IMPORTED);
    }
    std::ostringstream messages;
    std::streambuf* before = std::cerr.rdbuf(messages.rdbuf());
    DecompInterface decompiler;
    const bool opened = decompiler.openProgram(&program, false);
    std::cerr.rdbuf(before);
    test("the decompiler opens a program with 3000 namespaces", opened);
    test("without a complaint: " + messages.str(), messages.str().empty());
}

int main() {
    const std::string file = std::string(ENIGMA_CORPUS_DIR) + "/constants/constants";
    auto loader = createLoader();
    if (!loader || !loader->load(file + ".elf")) {
        std::cerr << "cannot load " << file << ".elf\n";
        return 1;
    }
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program(file, nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    loader->populateProgram(&program);
    StubTaskMonitor monitor;
    AutoAnalysisManager analysis(&program);
    analysis.initializeDefaultAnalyzers();
    analysis.startAnalysis(&monitor);

    testLanguage(program, ram);
    testReferences(program, file + ".refs");
    testManyNamespaces();
    std::cout << passed << " of " << total << " passed\n";
    return passed == total ? 0 : 1;
}
