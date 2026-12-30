// The byte order and the pointer size of a program are those of its language and compiler spec.
#include <ghidra/AddressSet.h>
#include <ghidra/BinaryLoader.h>
#include <ghidra/DataOperandReferenceAnalyzer.h>
#include <ghidra/DatabaseAdapter.h>
#include <ghidra/IntegerDataType.h>
#include <ghidra/MessageLog.h>
#include <ghidra/PointerDataType.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/Reference.h>
#include <ghidra/SleighLanguageProvider.h>
#include <ghidra/storage/SnapshotReader.h>
#include <ghidra/storage/SnapshotWriter.h>

#include <iostream>
#include <memory>
#include <set>
#include <string>

using namespace ghidra;

static int passed = 0, total = 0;
static void test(const std::string& name, bool ok) {
    ++total;
    passed += ok;
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
}

static void testTarget(const std::string& name, const Program& program, bool bigEndian, int pointerSize) {
    test(name + ": is " + (bigEndian ? "big" : "little") + " endian", program.getMemory()->isBigEndian() == bigEndian);
    test(name + ": has pointers of " + std::to_string(pointerSize) + " bytes, not " +
         std::to_string(program.getDefaultPointerSize()), program.getDefaultPointerSize() == pointerSize);
}

/// The functions one() to four() that the table in the data of tests/corpus/pointers refers to
static void testTable(const std::string& name, ProgramDB& program, GenericAddressSpace& ram, uint64_t table,
                      const std::set<int64_t>& functions, PointerDataType& functionPointer) {
    const int size = program.getDefaultPointerSize();
    AddressSet entries;
    std::set<int64_t> read, referenced;
    for (int i = 0; i < 4; ++i) {
        const Address at(&ram, static_cast<int64_t>(table) + i * size);
        read.insert(static_cast<int64_t>(size == 8 ? program.getMemory()->getLong(at) : program.getMemory()->getInt(at)));
        program.getListing()->createData(at, &functionPointer, size);
        entries.addRange(at, at.add(size - 1));
    }
    test(name + ": memory reads the addresses in the table", read == functions);

    MessageLog log;
    DataOperandReferenceAnalyzer().added(&program, entries, nullptr, log);
    for (int i = 0; i < 4; ++i)
        for (const Reference* r : program.getReferenceManager()->getReferencesFrom(Address(&ram, static_cast<int64_t>(table) + i * size)))
            referenced.insert(r->getToAddress().getOffset());
    test(name + ": DataOperandReferenceAnalyzer refers to the functions", referenced == functions);
}

static void testFile(const std::string& file, bool bigEndian, int pointerSize, uint64_t table = 0,
                     const std::set<int64_t>& functions = {}) {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program(file, nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    auto loader = createLoader();
    if (!loader->load(ENIGMA_CORPUS_DIR "/" + file) || !loader->populateProgram(&program)) {
        test(file + ": loads", false);
        return;
    }
    testTarget(file, program, bigEndian, pointerSize);
    // The listing keeps the pointer to the type, so the type must outlive the snapshot below
    std::unique_ptr<PointerDataType> functionPointer;
    if (table) {
        functionPointer = std::make_unique<PointerDataType>(&IntegerDataType::dataType());
        testTable(file, program, ram, table, functions, *functionPointer);
    }

    const auto snapshot = storage::SnapshotWriter::serialize(program);
    testTarget(file + " from a snapshot", *storage::SnapshotReader::deserialize(snapshot.data(), snapshot.size()),
               bigEndian, pointerSize);
}

/// Versions before this test wrote "big endian" into every snapshot
static void testOldSnapshot() {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program("old", nullptr, nullptr);
    program.setLanguageID(LanguageID("x86:LE:64:default"));
    auto* memory = new DefaultMemory(true);
    memory->createInitializedBlock("data", Address(&ram, 0x1000), 16);
    program.setMemory(memory);
    const auto snapshot = storage::SnapshotWriter::serialize(program);
    testTarget("an old snapshot of x86-64", *storage::SnapshotReader::deserialize(snapshot.data(), snapshot.size()), false, 8);
}

static void testDatabase(const std::string& language, bool bigEndian, int pointerSize) {
    ProgramDB program("saved", nullptr, nullptr), loaded("loaded", nullptr, nullptr);
    program.setLanguageID(LanguageID(language));
    auto adapter = createDatabaseAdapter();
    if (!adapter->open(":memory:") || !adapter->createSchema() || !adapter->populateProgram(&program) || !adapter->loadProgram(&loaded)) {
        test(language + ": goes through the database", false);
        return;
    }
    testTarget(language + " from the database", loaded, bigEndian, pointerSize);
}

static void testLanguage(const std::string& language, const std::string& compiler, bool bigEndian, int pointerSize) {
    ProgramDB program(language, nullptr, nullptr);
    program.setLanguageID(LanguageID(language));
    program.setCompilerSpecID(CompilerSpecID(compiler));
    testTarget(language + ":" + compiler, program, bigEndian, pointerSize);
}

int main() {
    testFile("pointers/pointers.x86_64.elf", false, 8, 0x202190, {0x201160, 0x201168, 0x201170, 0x201178});
    testFile("pointers/pointers.i386.elf", false, 4, 0x402110, {0x4010e0, 0x4010e8, 0x4010f0, 0x4010f8});
    testFile("pointers/pointers.ppc64.elf", true, 8, 0x10030270, {0x100101c8, 0x100101dc, 0x100101f0, 0x10010204});
    testFile("x64_dyn.elf", false, 8);
    testFile("aarch64_fib.elf", false, 8);
    testFile("arm32_fib.elf", false, 4);
    testFile("mipsel_fib.elf", false, 4);
    testFile("ppc32_fib.elf", true, 4);

    testLanguage("x86:LE:16:Real Mode", "default", false, 2);
    testLanguage("8051:BE:24:mx51", "default", true, 3);             // its compiler spec gives no pointer size
    testLanguage("8051:BE:24:cip-51", "default", true, 2);           // nor does this, and its size of 24 is not that of an address
    testLanguage("MIPS:BE:64:default", "default", true, 8);
    testLanguage("PowerPC:BE:64:64-32addr", "default", true, 4);     // 64-bit registers, 32-bit pointers
    testLanguage("PowerPC:BE:32:e500", "default", true, 4);          // the same, but only its address space says so
    testLanguage("ARM:LEBE:32:v8LEInstruction", "default", true, 4); // little-endian code, big-endian data
    testLanguage("x86:LE:64:default", "no such compiler", false, 8);

    testOldSnapshot();
    testDatabase("x86:LE:64:default", false, 8);
    testDatabase("MIPS:BE:64:default", true, 8);

    // The Language object says the same as its ID
    ProgramDB attached("attached", nullptr, nullptr);
    attached.setLanguage(SleighLanguageProvider::getSleighLanguageProvider().getLanguage(LanguageID("MIPS:BE:64:default"), nullptr));
    testTarget("a program with the Language object MIPS:BE:64:default", attached, true, 8);

    std::cout << passed << "/" << total << " tests passed\n";
    return passed == total ? 0 : 1;
}
