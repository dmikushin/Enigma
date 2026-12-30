/**
 * SymbolTable: a name at an address is one symbol, and an entry point is one entry.
 */
#include <iostream>

#include "ghidra/AddressSpace.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/SymbolTable.h"

using namespace ghidra;

static int failed = 0;
static void test(const char* name, bool ok) {
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << std::endl;
    failed += !ok;
}

int main() {
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program("symbols", nullptr, nullptr);
    auto& spaces = dynamic_cast<ProgramAddressFactory&>(*program.getAddressFactory());
    spaces.addAddressSpace(&ram);
    spaces.setDefaultSpace(&ram);
    SymbolTable& symbols = *program.getSymbolTable();
    const Address here(&ram, 0x1000), there(&ram, 0x2000);

    Symbol* first = symbols.createLabel(here, "name", SourceType::IMPORTED);
    test("the same label again is the first one", symbols.createLabel(here, "name", SourceType::ANALYSIS) == first);
    test("and keeps its source", first->getSource() == SourceType::IMPORTED);
    test("one symbol is at the address", symbols.getSymbols(here).size() == 1 && symbols.getNumSymbols() == 1);
    Symbol* elsewhere = symbols.createLabel(there, "name", SourceType::IMPORTED);
    test("the name at another address is another symbol", elsewhere != first);
    test("another name at the address is another symbol", symbols.createLabel(here, "alias", SourceType::IMPORTED) != first);
    Namespace* ns = symbols.createNameSpace(nullptr, "scope", SourceType::IMPORTED);
    test("the name in another namespace is another symbol",
         symbols.createLabel(here, "name", ns, SourceType::IMPORTED) != first);
    symbols.removeSymbolSpecial(first);
    test("a removed label can be made again", symbols.createLabel(here, "name", SourceType::IMPORTED) != nullptr &&
                                                  symbols.getSymbols(here).size() == 3);

    symbols.addExternalEntryPoint(there);
    symbols.addExternalEntryPoint(here);
    symbols.addExternalEntryPoint(there);
    test("an entry point counts once", symbols.getExternalEntryPoints().size() == 2);
    symbols.removeExternalEntryPoint(there);
    test("a removed entry point is none", !symbols.isExternalEntryPoint(there) && symbols.isExternalEntryPoint(here));
    return failed != 0;
}
