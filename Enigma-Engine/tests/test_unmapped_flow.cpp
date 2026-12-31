// What a one-function ELF makes the decompiler do: flow and jump tables that leave the bytes of the file, as in an ELF that holds one function,
// a one-byte stub per callee and a few table entries. Like Ghidra, the decompiler must stop there
// ("Bad instruction", an unrecovered jump); it must not decode zeros in place of absent memory.
//
//     enigma_test_unmapped_flow ENIGMA_DECOMPILE_FULL WORK_DIRECTORY DATA_DIRECTORY
//
// Each ELF goes through both front ends: DecompInterface and the command line tool, whose load
// images are different classes, and DecompilerAdapter where a case names it.
#include "ghidra/PassedArguments.h"
#include "ghidra/Address.h"
#include "ghidra/AddressSpace.h"
#include "ghidra/BinaryLoader.h"
#include "ghidra/DecompInterface.h"
#include "ghidra/DecompilerAdapter.h"
#include "ghidra/Function.h"
#include "ghidra/FunctionManager.h"
#include "ghidra/Memory.h"
#include "ghidra/ProgramAddressFactory.h"
#include "ghidra/ProgramDB.h"
#include "ghidra/TaskMonitor.h"
#include "ghidra/patch/PatchMemory.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

bool functionHasSize = true;
std::string functionName = "function";
bool stubIsThunk = false;  // mark the called function as the loader marks the PLT entry of an import
std::string secondStub; // a function at secondStubAddress, if it has a name
constexpr uint64_t codeAddress = 0x401000, stubAddress = 0x402000, tableAddress = 0x403000, secondStubAddress = stubAddress + 16;
int failures = 0;
std::string tool, work;

void check(const std::string& name, bool ok, const std::string& detail) {
    std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
    if (!ok) std::cout << detail << "\n";
    failures += !ok;
}

struct Section { uint64_t address; std::string bytes; bool code; };

// ET_EXEC for x86-64: one PT_LOAD and one section for each entry, a symbol for the function and the stub.
std::string elf(const std::vector<Section>& sections, const std::string& stubName) {
    std::string file(64, '\0');
    const auto put = [&](size_t at, uint64_t value, int size) {
        for (int i = 0; i < size; ++i) file[at + i] = static_cast<char>(value >> (8 * i));
    };
    const auto append = [&](std::initializer_list<std::pair<uint64_t, int>> fields) {
        for (const auto& f : fields) {
            file.resize(file.size() + f.second);
            put(file.size() - f.second, f.first, f.second);
        }
    };
    const size_t count = sections.size();
    std::vector<uint64_t> offsets;
    std::memcpy(&file[0], "\177ELF\2\1\1", 7);
    file.resize(64 + 56 * count);
    for (const auto& s : sections) {
        offsets.push_back(file.size());
        file += s.bytes;
    }
    for (size_t i = 0; i < count; ++i) {
        const size_t h = 64 + 56 * i, size = sections[i].bytes.size();
        put(h, 1, 4); put(h + 4, sections[i].code ? 5 : 4, 4);
        put(h + 8, offsets[i], 8); put(h + 16, sections[i].address, 8); put(h + 24, sections[i].address, 8);
        put(h + 32, size, 8); put(h + 40, size, 8); put(h + 48, 1, 8);
    }
    const uint64_t symbols = file.size();
    file.resize(file.size() + 24);
    append({{1, 4}, {0x12, 1}, {0, 1}, {1, 2}, {codeAddress, 8}, {functionHasSize ? sections[0].bytes.size() : 0, 8}});
    append({{functionName.size() + 2, 4}, {0x12, 1}, {0, 1}, {2, 2}, {stubAddress, 8}, {1, 8}});
    if (!secondStub.empty())
        append({{functionName.size() + stubName.size() + 3, 4}, {0x12, 1}, {0, 1}, {2, 2}, {secondStubAddress, 8}, {1, 8}});
    const uint64_t strings = file.size();
    file += '\0' + functionName + '\0' + stubName + '\0' + secondStub + '\0';
    const uint64_t names = file.size();
    file += std::string("\0.s\0.symtab\0.strtab\0", 20);
    const uint64_t headers = file.size();
    file.resize(file.size() + 64);
    for (size_t i = 0; i < count; ++i)
        append({{1, 4}, {1, 4}, {sections[i].code ? 6u : 2u, 8}, {sections[i].address, 8}, {offsets[i], 8},
                {sections[i].bytes.size(), 8}, {0, 8}, {1, 8}, {0, 8}});
    append({{4, 4}, {2, 4}, {0, 8}, {0, 8}, {symbols, 8}, {strings - symbols, 8}, {count + 2, 4}, {1, 4}, {1, 8}, {24, 8}});
    append({{12, 4}, {3, 4}, {0, 8}, {0, 8}, {strings, 8}, {names - strings, 8}, {0, 8}, {1, 8}, {0, 8}});
    append({{1, 4}, {3, 4}, {0, 8}, {0, 8}, {names, 8}, {headers - names, 8}, {0, 8}, {1, 8}, {0, 8}});
    put(16, 2, 2); put(18, 62, 2); put(20, 1, 4); put(24, codeAddress, 8); put(32, 64, 8); put(40, headers, 8);
    put(52, 64, 2); put(54, 56, 2); put(56, count, 2); put(58, 64, 2); put(60, count + 4, 2); put(62, count + 3, 2);
    return file;
}

std::string little(int64_t value) {
    std::string s;
    for (int i = 0; i < 4; ++i) s += static_cast<char>(value >> (8 * i));
    return s;
}

std::string throughLibrary(const std::string& path, uint64_t entry, bool adapter) {
    auto loader = ghidra::createLoader();
    if (!loader->load(path)) return "not loaded";
    ghidra::GenericAddressSpace ram("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
    ghidra::ProgramDB program("test", nullptr, nullptr);
    auto* spaces = dynamic_cast<ghidra::ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    if (!loader->populateProgram(&program)) return "no program";
    if (stubIsThunk) {
        ghidra::Function* stub = program.getFunctionManager()->getFunctionAt(ghidra::Address(&ram, stubAddress));
        if (!stub) return "no function to mark as a thunk";
        stub->setThunk(true);
    }
    const ghidra::Address at(&ram, static_cast<int64_t>(entry));
    if (adapter) {
        auto* functions = program.getFunctionManager();
        auto* function = functions->getFunctionAt(at);
        if (!function)
            function = functions->createFunction("function", at, ghidra::AddressSet(at, at),
                                                 ghidra::SourceType::USER_DEFINED);
        auto decompiler = ghidra::createDecompilerAdapter();
        if (!decompiler->initialize(&program)) return "not initialized";
        const auto result = decompiler->decompileFunction(function);
        std::string text = result.cCode;
        for (const auto& w : result.warnings) text += w + "\n";
        return text;
    }
    ghidra::DecompInterface decompiler;
    if (!decompiler.openProgram(&program)) return "not opened";
    ghidra::StubTaskMonitor monitor;
    const auto result = decompiler.decompileFunction(at, &monitor);
    return result.decompiled ? result.cCode : monitor.getMessage();
}

std::string throughInterface(const std::string& path) { return throughLibrary(path, codeAddress, false); }

std::string throughTool(const std::string& path, uint64_t entry, const std::string& options = "") {
    const std::string out = work + "/" + path.substr(path.rfind('/') + 1) + ".c";
    std::remove(out.c_str());
    std::ostringstream command;
    command << "\"" << tool << "\" -no-crt -max-func 1 " << options << " -entry " << std::hex << entry
            << " -o \"" << out << "\" \"" << path << "\" > \"" << out << ".log\" 2>&1";
    const int status = std::system(command.str().c_str());
    std::ostringstream text;
    if (status) text << "exit status " << status << "\n" << std::ifstream(out + ".log").rdbuf();
    else text << std::ifstream(out).rdbuf();
    return text.str();
}

struct Expected { std::vector<std::string> present, absent; };
bool withTool = true; // the tool has a pipeline of its own, which gives calls no prototypes

void checkText(const std::string& name, const std::string& text, const Expected& e) {
    bool ok = true;
    for (const auto& p : e.present) ok = ok && text.find(p) != std::string::npos;
    for (const auto& p : e.absent) ok = ok && text.find(p) == std::string::npos;
    check(name, ok, text.substr(0, 3000));
}

void checkAdapter(const std::string& name, const std::string& path, const Expected& e) {
    checkText(name + ", DecompilerAdapter", throughLibrary(path, codeAddress, true), e);
}

void run(const std::string& name, const std::vector<Section>& sections, const std::string& stub, const Expected& e,
         const Expected* tool = nullptr) {
    const std::string path = work + "/" + name + ".elf";
    std::ofstream(path, std::ios::binary) << elf(sections, stub);
    for (const bool cli : {false, true}) {
        if (cli && !withTool) continue;
        const std::string text = cli ? throughTool(path, codeAddress) : throughInterface(path);
        checkText(name + (cli ? ", tool" : ", DecompInterface"), text, cli && tool ? *tool : e);
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 4) return 2;
    tool = argv[1];
    work = argv[2];
    const Section ret{stubAddress, "\xc3", true};
    const std::string callStub = "\xe8" + little(static_cast<int64_t>(stubAddress - codeAddress - 5)); // first instruction

    // The last instruction calls a function that does not return but is not known to be one.
    run("call_at_end", {{codeAddress, callStub, true}, ret}, "myAssert",
        {{"myAssert(", "Bad instruction - Truncating control flow here", "halt_baddata"}, {}});
    checkAdapter("call_at_end", work + "/call_at_end.elf",
                 {{"halt_baddata"}, {"myAssert(", "Bad instruction - Truncating control flow here"}});
    // Only two of the five bytes of the call exist: flow ends at the call, not behind it.
    run("cut_off_instruction", {{codeAddress, std::string("\x90\xe8\x00", 3), true}, ret}, "myAssert",
        {{"Bad instruction - Truncating control flow here", "halt_baddata()"}, {"myAssert("}});
    checkAdapter("cut_off_instruction", work + "/cut_off_instruction.elf",
                 {{"halt_baddata()"}, {"myAssert("}});

    // movzx eax,dil; cmp al,LIMIT; jae +0x22; lea rdx,[table]; movsxd rax,[rdx+rax*4]; add rax,rdx; jmp rax;
    // at 0x18, 0x1e, 0x24: mov eax,N; ret; at 0x2a: xor eax,eax; ret
    const auto jump = [](int limit) {
        return "\x40\x0f\xb6\xc7\x3c" + std::string(1, static_cast<char>(limit)) +
               "\x73\x22\x48\x8d\x15" +
               little(static_cast<int64_t>(tableAddress - codeAddress - 0xf)) +
               "\x48\x63\x04\x82\x48\x01\xd0\xff\xe0" +
               "\xb8" + little(11) + "\xc3\xb8" + little(22) + "\xc3\xb8" + little(33) + "\xc3\x31\xc0\xc3";
    };
    const Expected interfaceJump{{"&DAT_00403000 + *(int *)(&DAT_00403000 + (ulong)param_1 * 4)", "return 0;",
                                  "Could not emulate address calculation", "Treating indirect jump as call"},
                                 {"switch", "halt_baddata"}};
    const Expected toolJump{{"* 4 + 0x403000) + 0x403000)", "return 0;",
                             "Could not emulate address calculation", "Treating indirect jump as call"},
                            {"switch", "halt_baddata"}};
    std::string table;
    for (int i = 0; i < 255; ++i)
        table += little(static_cast<int64_t>(codeAddress + 0x18 + 6 * (i % 3)) - static_cast<int64_t>(tableAddress));
    run("whole_jump_table", {{codeAddress, jump(255), true}, ret, {tableAddress, table, false}}, "unused",
        {{"switch", "0x21"}, {"Treating indirect jump as call", "halt_baddata"}});
    checkAdapter("whole_jump_table", work + "/whole_jump_table.elf",
                 {{"switch", "0x21"}, {"Treating indirect jump as call", "halt_baddata"}});
    // The code admits 255 entries, the file holds three.
    run("cut_off_jump_table", {{codeAddress, jump(255), true}, ret, {tableAddress, table.substr(0, 12), false}}, "unused",
        interfaceJump, &toolJump);
    checkAdapter("cut_off_jump_table", work + "/cut_off_jump_table.elf",
                 {{"* 4 + 0x403000) + 0x403000)", "return 0;"},
                  {"Could not emulate address calculation", "Treating indirect jump as call", "halt_baddata", "switch"}});

    // A case jumps to another function, and the symbol of this one has no size.
    std::string tail = jump(255);
    tail.replace(0x24, 6, "\xe9" + little(static_cast<int64_t>(stubAddress - codeAddress - 0x29)) + "\x90");
    functionHasSize = false;
    run("tail_call_in_switch", {{codeAddress, tail, true}, ret, {tableAddress, table, false}}, "callee",
        {{"switch", "callee("}, {}});
    functionHasSize = true;

    // mov eax,[v]; test eax,eax; jne +5; call callee; mov dword [v],1; ret -- v is zero, in a
    // section that is not marked writable
    const auto toVariable = [](uint64_t end) { return little(static_cast<int64_t>(tableAddress - codeAddress - end)); };
    const std::string writes = "\x8b\x05" + toVariable(6) + "\x85\xc0\x75\x05\xe8" +
        little(static_cast<int64_t>(stubAddress - codeAddress - 0xf)) + "\xc7\x05" + toVariable(0x19) +
        little(1) + "\xc3";
    run("written_variable", {{codeAddress, writes, true}, ret, {tableAddress, std::string(4, '\0'), false}}, "callee",
        {{"if (", "callee("}, {"unreachable block"}});

    // A parameter of an unknown type by value: xor edx,edx; mov esi,7; jmp f(void*, int, Kind).
    // Nothing reads rdi before, so the decompiler alone would pass (void) or the constants only.
    const std::string enumeration = std::string("\x31\xd2\xbe") + little(7) + "\xe9" +
        little(static_cast<int64_t>(stubAddress - codeAddress - 0xc));
    // while (true) { p = this->v[4](this, x, 0, 0); p->v[3](p, x); if (this->flag) return; stop(0, x, 200, 0); }
    // The zeros are XOR EDX,EDX and XOR ECX,ECX before each call. The XOR of one call reads the
    // register that holds the last argument of the other; this is no use of the argument.
    const std::string indirect(
        "\x53\x55\x41\x54\x48\x89\xfd\x48\x89\xf3\x48\x8b\x45\x00\x31\xc9\x31\xd2\x48\x89\xde\x48\x89\xef"
        "\xff\x50\x20\x49\x89\xc4\x48\x8b\x00\x48\x89\xde\x4c\x89\xe7\xff\x50\x18\x80\x7d\x08\x00\x75\x13"
        "\x31\xc9\xba\xc8\x00\x00\x00\x31\xff\x48\x89\xde\xe8\xbf\x0f\x00\x00\xeb\xc7\x41\x5c\x5d\x5b\xc3", 72);
    run("argument_of_indirect_call", {{codeAddress, indirect, true}, ret}, "_Z4stopPKcS0_i4Kind",
        {{",0,0);", ",200,0);"}, {}});
    // The same with note(this, x, 0, 0) as the first call, and note(char const*, ...)
    const std::string variadic(
        "\x53\x55\x41\x54\x48\x89\xfd\x48\x89\xf3\x48\x8b\x45\x00\x31\xc9\x31\xd2\x31\xc0\x48\x89\xde\x48"
        "\x89\xef\xe8\xf1\x0f\x00\x00\x4c\x8b\x65\x10\x49\x8b\x04\x24\x48\x89\xde\x4c\x89\xe7\xff\x50\x18"
        "\x80\x7d\x08\x00\x75\x13\x31\xc9\xba\xc8\x00\x00\x00\x31\xff\x48\x89\xde\xe8\xb9\x0f\x00\x00\xeb"
        "\xc1\x41\x5c\x5d\x5b\xc3", 78);
    const Section stubs{stubAddress, "\xc3" + std::string(15, '\x90') + "\xc3", true};
    secondStub = "_Z4notePKcz";
    run("argument_of_variadic_call", {{codeAddress, variadic, true}, stubs}, "_Z4stopPKcS0_i4Kind",
        {{",0,0);", ",200,0);"}, {}});
    // note(this); stop(this, this, 5): nothing writes ECX after note(), it holds garbage.
    const std::string unwritten(
        "\x53\x48\x89\xfb\x31\xc0\xe8\x05\x10\x00\x00\xba\x05\x00\x00\x00\x48\x89\xde\x48\x89\xdf\xe8\xe5"
        "\x0f\x00\x00\x5b\xc3", 29);
    withTool = false;
    run("argument_nobody_writes", {{codeAddress, unwritten, true}, stubs}, "_Z4stopPKcS0_i4Kind",
        {{"param_1,5);"}, {"CX"}});
    // run(this, int) { note(this); stop(this, garbage, garbage, 1); }: the first pass finds one argument,
    // and nothing may be made up to reach the fourth.
    const std::string hole(
        "\x53\x48\x89\xfb\x31\xc0\xe8\x05\x10\x00\x00\xb9\x01\x00\x00\x00\x48\x89\xdf\xe8\xe8\x0f\x00\x00"
        "\x5b\xc3", 26);
    functionName = "_Z3runPvi";
    run("argument_behind_garbage", {{codeAddress, hole, true}, stubs}, "_Z4stopPKcS0_i4Kind",
        {{"stop(param_1);"}, {}});
    functionName = "function";
    secondStub.clear();
    // mov ecx,1; jmp stop: the fourth register is written for stop(), the others are passed on.
    const std::string forwarded(
        "\xb9\x01\x00\x00\x00\xe9\xf6\x0f\x00\x00", 10);
    run("arguments_passed_on", {{codeAddress, forwarded, true}, ret}, "_Z4stopPKcS0_i4Kind",
        {{"stop(param_1,", ",1);"}, {}});
    // mov cl,1; jmp stop: this writes a part of the fourth register only.
    const std::string partial(
        "\xb1\x01\xe9\xf9\x0f\x00\x00", 7);
    run("part_of_an_argument", {{codeAddress, partial, true}, ret}, "_Z4stopPKcS0_i4Kind", {{"stop();"}, {}});

    // int function(char const* s) { return atoi(s) + 1; }, and atoi() is a thunk. Its callers need the
    // prototype of the import, for a C name from the library archive, for a C++ name from the name.
    const std::string calls = std::string("\x48\x83\xec\x08\xe8") + little(static_cast<int64_t>(stubAddress - codeAddress - 9)) +
        "\x83\xc0\x01\x48\x83\xc4\x08\xc3";
    stubIsThunk = true;
    run("thunk_of_c_import", {{codeAddress, calls, true}, ret}, "atoi", {{"atoi(param_1)"}, {"atoi()"}});
    run("thunk_of_cpp_import", {{codeAddress, calls, true}, ret}, "_Z5parsePKc", {{"parse(param_1)"}, {"parse()"}});
    stubIsThunk = false;
    withTool = true;

    const ghidra::PassedArguments passed{{0x10, 2}, {0x20, 0}};
    check("losesArguments", !ghidra::losesArguments(passed, passed) && !ghidra::losesArguments(passed, {{0x10, 3}, {0x20, 0}, {0x30, 1}}) &&
          ghidra::losesArguments(passed, {{0x10, 1}, {0x20, 0}}) && ghidra::losesArguments(passed, {{0x10, 2}}), "");
    run("enumeration_by_value", {{codeAddress, enumeration, true}, ret}, "_Z4sendPvi4Kind", {{"7,0)"}, {}});

    // The code admits four entries, the file holds three and a half.
    run("cut_off_table_entry", {{codeAddress, jump(4), true}, ret, {tableAddress, table.substr(0, 14), false}}, "unused",
        interfaceJump, &toolJump);
    checkAdapter("cut_off_table_entry", work + "/cut_off_table_entry.elf",
                 {{"* 4 + 0x403000) + 0x403000)", "return 0;"},
                  {"Could not emulate address calculation", "Treating indirect jump as call", "switch", "halt_baddata"}});

    // The bytes exist, but in two adjacent memory blocks: nothing is missing.
    const std::string call42 = callStub + "\xb8" + little(42) + "\xc3";
    run("instruction_in_two_blocks", {{codeAddress, call42.substr(0, 2), true},
        {codeAddress + 2, call42.substr(2), true}, ret}, "callee",
        {{"return 0x2a", "callee("}, {"halt_baddata"}});
    checkAdapter("instruction_in_two_blocks", work + "/instruction_in_two_blocks.elf",
                 {{"return 0x2a"}, {"halt_baddata"}});
    run("table_entry_in_two_blocks", {{codeAddress, jump(255), true}, ret, {tableAddress, table.substr(0, 6), false},
        {tableAddress + 6, table.substr(6), false}}, "unused",
        {{"switch", "0x21"}, {"halt_baddata"}});
    checkAdapter("table_entry_in_two_blocks", work + "/table_entry_in_two_blocks.elf",
                 {{"switch", "0x21"}, {"halt_baddata"}});
    // mov eax,imm32 whose first two bytes and last byte exist, but not those between them.
    run("hole_in_instruction", {{codeAddress, "\xb8\x07", true}, {codeAddress + 4, std::string("\0\xc3", 2), true}, ret},
        "unused", {{"halt_baddata()"}, {"return"}});
    checkAdapter("hole_in_instruction", work + "/hole_in_instruction.elf",
                 {{"halt_baddata()"}, {"return"}});

    // A 32-bit program: its last call does not return.
    {
        const std::string path = std::string(argv[3]) + "/i386.elf";
        checkText("i386, DecompInterface", throughLibrary(path, 0x804b000, false),
                  {{"case 5:", "stop(\"bad kind\");", "halt_baddata()"}, {}});
        checkText("i386, DecompilerAdapter", throughLibrary(path, 0x804b000, true),
                  {{"case 5:", "func_0x0804a000(0x8049000);", "halt_baddata()"}, {}});
        checkText("i386, tool", throughTool(path, 0x804b000),
                  {{"case 5:", "stop(0x8049000);", "halt_baddata()"}, {}});
    }

    // Raw binaries, which the tool maps as a whole: jmp to the last instruction; a stub; a call of the stub.
    // The tool used to bound the flow only in files below 100000 bytes.
    for (const size_t size : {size_t(64), size_t(100001)}) {
        std::string raw(size, '\x90');
        raw.replace(0, 6, "\xe9" + little(static_cast<int64_t>(size) - 10) + "\xc3");
        raw.replace(size - 5, 5, "\xe8" + little(5 - static_cast<int64_t>(size)));
        const std::string name = "raw_" + std::to_string(size), path = work + "/" + name + ".bin";
        std::ofstream(path, std::ios::binary) << raw;
        checkText(name + ", tool", throughTool(path, 0x1000, "-base 1000"),
                  {{"sub_0x1005(", "halt_baddata"}, {}});
    }

    // A patched program reads its memory through PatchMemory: a read over the end is short, not refused.
    ghidra::GenericAddressSpace ram("ram", 64, ghidra::AddressSpace::TYPE_RAM, 1);
    auto memory = std::make_unique<ghidra::DefaultMemory>(false);
    memory->createInitializedBlock("code", ghidra::Address(&ram, 0x1000), 4, uint8_t(0x90), false);
    ghidra::patch::PatchMemory patched(std::move(memory));
    uint8_t bytes[16] = {};
    check("read over the end of memory, PatchMemory",
          patched.getBytes(ghidra::Address(&ram, 0x1001), bytes, 16) == 3 && bytes[2] == 0x90 && bytes[3] == 0, "");
    return failures != 0;
}
