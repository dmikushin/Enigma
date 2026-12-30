/**
 * What the loader gives to a program before any analysis, as the tab-separated records of
 * tools/ghidra_scripts/LoaderDump.java. tests/test_loader_fields.py compares the two.
 *
 *   enigma_dump_loader FILE OUTDIR [REBASE_HEX]
 *
 *   image_base ADDRESS
 *   block  SPACE START SIZE NAME PERMISSIONS INITIALIZED FILE      FILE in OUTDIR has the bytes, "-" if there are none
 *   psym   SPACE ADDRESS NAME TYPE PRIMARY ENTRY THUNKED           functions first, then the symbol table
 *   preloc ADDRESS TYPE SYMBOL-INDEX SYMBOL STATUS LENGTH ADDEND
 *   symbol NAME ADDRESS BINDING                                    symbols of the file
 *   library NAME
 */
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "ghidra/AddressSpace.h"
#include "ghidra/BinaryLoader.h"
#include "ghidra/ExternalManager.h"
#include "ghidra/Function.h"
#include "ghidra/FunctionIterator.h"
#include "ghidra/FunctionManager.h"
#include "ghidra/Memory.h"
#include "ghidra/MemoryBlock.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/RelocationTable.h"
#include "ghidra/Symbol.h"
#include "ghidra/SymbolIterator.h"
#include "ghidra/SymbolTable.h"

using namespace ghidra;

static std::string escaped(const std::string& s) {
    std::string r;
    char b[8];
    for (unsigned char c : s) {
        if (c < 0x21 || c > 0x7e || c == '\\') {
            std::snprintf(b, sizeof b, "\\x%02x", c);
            r += b;
        } else {
            r += static_cast<char>(c);
        }
    }
    return r;
}

static std::string hex(uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v));
    return b;
}

static std::string where(const Address& a) {
    return (a.isExternalAddress() ? "EXTERNAL" : a.getAddressSpace()->getName()) + "\t" +
           hex(static_cast<uint64_t>(a.getOffset()));
}

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: enigma_dump_loader FILE OUTDIR [REBASE_HEX]\n";
        return 2;
    }
    const std::string dir = argv[2];
    auto loader = createLoader();
    if (!loader->load(argv[1])) {
        std::cerr << "enigma_dump_loader: the loader refuses " << argv[1] << "\n";
        return 1;
    }
    if (argc > 3 && !loader->rebase(std::strtoull(argv[3], nullptr, 16))) {
        std::cerr << "enigma_dump_loader: the loader cannot move " << argv[1] << "\n";
        return 1;
    }
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program(argv[1], nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    try {
        if (!loader->populateProgram(&program)) {
            std::cerr << "enigma_dump_loader: populateProgram() returned false\n";
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "enigma_dump_loader: populateProgram() threw: " << e.what() << "\n";
        return 1;
    }

    std::ofstream out(dir + "/dump.tsv");
    out << "image_base\t" << hex(loader->getImageBase()) << "\n";
    int n = 0;
    for (MemoryBlock* b : program.getMemory()->getBlocks()) {
        std::string file = "-";
        if (b->isInitialized()) {
            file = "block" + std::to_string(n) + ".bin";
            std::vector<uint8_t> bytes(static_cast<size_t>(b->getSize()));
            for (size_t at = 0; at < bytes.size();) {
                const int part = static_cast<int>(std::min<size_t>(bytes.size() - at, 1 << 30));
                const int got = b->getBytes(b->getStart().add(static_cast<int64_t>(at)), bytes.data() + at, part);
                if (got <= 0) {
                    std::cerr << "enigma_dump_loader: short read in block " << b->getName() << "\n";
                    return 1;
                }
                at += static_cast<size_t>(got);
            }
            std::ofstream(dir + "/" + file, std::ios::binary)
                .write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        out << "block\t" << where(b->getStart()) << "\t" << hex(static_cast<uint64_t>(b->getSize())) << "\t"
            << escaped(b->getName()) << "\t" << (b->isRead() ? 'r' : '-') << (b->isWrite() ? 'w' : '-')
            << (b->isExecute() ? 'x' : '-') << "\t" << (b->isInitialized() ? "initialized" : "-") << "\t" << file << "\n";
        ++n;
    }

    SymbolTable* symbols = program.getSymbolTable();
    auto entry = [&](const Address& a) { return symbols->isExternalEntryPoint(a) ? "entry" : "-"; };
    FunctionIterator functions = program.getFunctionManager()->getFunctions(true);
    while (functions.hasNext()) {
        const Function* f = functions.next();
        out << "psym\t" << where(f->getEntryPoint()) << "\t" << escaped(f->getName()) << "\tFUNCTION\tprimary\t"
            << entry(f->getEntryPoint()) << "\t"
            << (f->isThunk() && f->getThunkedFunction() ? std::string(f->getThunkedFunction()->isExternal() ? "" : "ram:") +
                    escaped(f->getThunkedFunction()->getName()) : "-") << "\n";
    }
    SymbolIterator it = symbols->getAllProgramSymbols(false);
    while (it.hasNext()) {
        const Symbol* s = it.next();
        out << "psym\t" << where(s->getAddress()) << "\t" << escaped(s->getName()) << "\t"
            << symbolTypeToString(s->getSymbolType()) << "\t" << (s->isPrimary() ? "primary" : "-") << "\t"
            << entry(s->getAddress()) << "\t-\n";
    }

    for (const Relocation& r : program.getRelocationTable()->getRelocations()) {
        const auto& values = r.getValues();
        out << "preloc\t" << hex(static_cast<uint64_t>(r.getAddress().getOffset())) << "\t" << r.getType() << "\t"
            << hex(values.empty() ? 0 : static_cast<uint64_t>(values[0])) << "\t" << escaped(r.getSymbolName()) << "\t"
            << (r.getStatus() == Relocation::Status::APPLIED ? "APPLIED"
                : r.getStatus() == Relocation::Status::APPLIED_OTHER ? "APPLIED_OTHER" : "UNSUPPORTED") << "\t" << r.getLength() << "\t"
            << (values.size() < 2 ? "-" : hex(static_cast<uint64_t>(values[1]))) << "\n";
    }
    for (const std::string& name : program.getExternalManager()->getExternalLibraryNames()) out << "library\t" << escaped(name) << "\n";
    for (const SymbolInfo& s : loader->getSymbols())
        out << "symbol\t" << escaped(s.name) << "\t" << hex(s.address) << "\t" << static_cast<int>(s.binding) << "\n";
    out << "end\n";
    out.close();
    return out ? 0 : 1;
}
