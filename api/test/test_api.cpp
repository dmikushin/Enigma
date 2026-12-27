// enigma/Decompiler.h against the enigma-decompile-one executable, and its promises about
// errors, reuse, threads and standard output.
//
//     test_api DRIVER onefunc.elf SPECIFICATIONS WORK
#include <enigma/Decompiler.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <thread>

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

static int passed = 0, total = 0;
static void test(const std::string& name, bool ok) {
    ++total;
    passed += ok;
    std::fprintf(stderr, "[%s] %s\n", ok ? "PASS" : "FAIL", name.c_str());
}

static std::string driverText(const std::string& driver, const std::string& elf, unsigned long address,
                              const std::string& members = "") {
    std::ostringstream command;
    command << "env -i '" << driver << "' '" << elf << "' " << std::hex << address;
    if (!members.empty()) command << " '" << members << "'";
    command << " 2>/dev/null";
    std::string text;
    FILE* pipe = popen(command.str().c_str(), "r");
    if (!pipe) return "";
    char buffer[4096];
    for (size_t n; (n = fread(buffer, 1, sizeof buffer, pipe)) > 0;) text.append(buffer, n);
    return pclose(pipe) == 0 ? text : "";
}

template <class F>
static void fails(const std::string& name, enigma::ErrorCode code, const std::string& reason, F&& call) {
    std::string got = "no exception";
    bool ok = false;
    try {
        call();
    } catch (const std::exception& e) {
        got = e.what();
        const auto* error = dynamic_cast<const enigma::Error*>(&e);
        ok = error && error->code() == code && got.find(reason) != std::string::npos;
    }
    test(name + " -> " + got, ok);
}

int main(int argc, char** argv) {
    if (argc != 5) return 2;
    const std::string driver = argv[1], elf = argv[2], specifications = argv[3];
    const fs::path work = argv[4];
    fs::remove_all(work);
    fs::create_directories(work / "empty");
    fs::create_directories(work / "other");
    std::ofstream(work / "other" / "x.ldefs") << "<language_definitions><language/></language_definitions>\n";
    fs::create_directories(work / "damaged");
    std::ofstream(work / "damaged" / "x.ldefs") << "<language_definitions><language";
    // A hostile environment for this process; driverText() runs the driver in an empty one.
    const fs::path debugLog = work / "debug.log", index = work / "fid" / "index" / "lmdb";
    fs::create_directories(index);
    std::ofstream(index / "data.mdb") << "not an index";
    setenv("DBG_LOG", debugLog.c_str(), 1);
    setenv("ENIGMA_DEBUG", "1", 1);
    setenv("DecompilerParameterAnalyzer.enabled", "false", 1);
    setenv("ENIGMA_FKS_DIR", (work / "fid").c_str(), 1);
    // Whatever reaches standard output, by any stream or library, ends in this file.
    const fs::path descriptorOutput = work / "stdout";
    dup2(open(descriptorOutput.c_str(), O_WRONLY | O_CREAT, 0600), STDOUT_FILENO);
    std::ostringstream standardOutput;
    std::streambuf* const original = std::cout.rdbuf(standardOutput.rdbuf());
    using enigma::ErrorCode;

    enigma::Options options;
    options.specifications = (work / "empty").string();
    fails("a directory without specifications", ErrorCode::Specifications, "no SLEIGH specifications",
          [&] { enigma::Decompiler{options}; });
    options.specifications = (work / "damaged").string();
    fails("a directory with a damaged .ldefs", ErrorCode::Specifications, "no SLEIGH specifications",
          [&] { enigma::Decompiler{options}; });
    // Neither directory was kept: the good one is accepted. It is a copy, to be damaged below.
    fs::copy(fs::path(specifications) / "x86", work / "x86");
    options.specifications = (work / "x86").string();
    const enigma::Decompiler decompiler(options);
    const enigma::Decompiler second; // the directory in use serves it
    options.specifications = (work / "other").string();
    fails("a second directory", ErrorCode::Specifications, "already uses", [&] { enigma::Decompiler{options}; });

    // The specifications of the file's processor go bad, and come back. First, because the engine
    // keeps an .sla file it has read. The texts below must not suffer from the failures.
    for (const char* file : {"x86-64.sla", "x86-64.pspec", "x86-64-gcc.cspec"}) {
        for (const char* damage : {"absent", "empty", "cut"}) {
            fs::rename(work / "x86" / file, work / "kept");
            if (*damage != 'a') fs::copy_file(work / "kept", work / "x86" / file);
            if (*damage == 'e') fs::resize_file(work / "x86" / file, 0);
            if (*damage == 'c') fs::resize_file(work / "x86" / file, 1000);
            fails(std::string(file) + " " + damage, ErrorCode::Specifications, "specification",
                  [&] { decompiler.decompile(elf, 0x402000); });
            fs::remove(work / "x86" / file);
            fs::rename(work / "kept", work / "x86" / file);
        }
    }

    const unsigned long addresses[] = {0x402000, 0x403000, 0x404000, 0x405000, 0x405800, 0x405c00, 0x406000};
    std::vector<std::string> texts;
    bool warned = false;
    for (unsigned long address : addresses) {
        const auto result = decompiler.decompile(elf, address);
        const std::string expected = driverText(driver, elf, address);
        std::ostringstream name;
        name << "0x" << std::hex << address << ": the text of enigma-decompile-one";
        test(name.str(), !expected.empty() && result.c == expected);
        test("  and the markup", result.markup.find("<syntax") != std::string::npos ||
                                     result.markup.find("<function") != std::string::npos);
        size_t warnings = 0, comments = 0;
        for (const auto& d : result.diagnostics)
            warnings += d.source == enigma::Diagnostic::Source::Decompiler && d.message.rfind("WARNING", 0) == 0;
        for (size_t at = 0; (at = result.c.find("/* WARNING", at)) != std::string::npos; ++at) ++comments;
        test("  and a diagnostic for each warning in it", warnings == comments);
        warned = warned || warnings;
        texts.push_back(result.c);
    }
    test("some function has a warning", warned);

    // Sink::put(char const*, int) as a member: its calls pass `this` and two arguments.
    const unsigned long pick = 0x405800, put = 0x401000;
    const auto calls = [](const std::string& c, size_t arguments) { // how many calls have so many
        size_t count = 0;
        const size_t body = c.find('{');
        for (size_t at = body; (at = c.find("4Sink3putEPKci", at)) != std::string::npos; ++at) {
            const size_t open = c.find('(', at), close = c.find(");", open);
            count += size_t(std::count(c.begin() + open, c.begin() + close, ',')) + 1 == arguments;
        }
        return count;
    };
    const std::string plain = decompiler.decompile(elf, pick).c, member = decompiler.decompile(elf, pick, {put}).c;
    std::fprintf(stderr, "%s%s", plain.c_str(), member.c_str());
    test("without the list the calls have two arguments", calls(plain, 2) == 3 && calls(plain, 3) == 0);
    test("with it three, `this` first", calls(member, 3) == 3 && calls(member, 2) == 0);
    test("calls of other functions stay", member.find("(\"second case\",1)") != std::string::npos);
    test("an empty list changes nothing", decompiler.decompile(elf, pick, {}).c == plain);
    test("an address without a function changes nothing", decompiler.decompile(elf, pick, {0x401abc}).c == plain);
    test("the list does not outlive its call", decompiler.decompile(elf, pick).c == plain);
    std::ofstream(work / "members") << "401000\n";
    std::ofstream(work / "no-members");
    test("the driver reads the list", driverText(driver, elf, pick, (work / "members").string()) == member);
    test("  and an empty one", driverText(driver, elf, pick, (work / "no-members").string()) == plain);
    for (const char* bad : {"40100g\n", "401000\n\n401001\n", "-1\n"}) {
        std::ofstream(work / "bad-members") << bad;
        test("  and refuses a bad line", driverText(driver, elf, pick, (work / "bad-members").string()).empty());
    }
    test("  and an absent file", driverText(driver, elf, pick, (work / "none").string()).empty());

    // Errors, each followed by proof that the object still works.
    std::ofstream(work / "text") << std::string(100, 'x');
    fs::copy_file(elf, work / "truncated.elf");
    fs::resize_file(work / "truncated.elf", 600);
    fails("a missing file", ErrorCode::InvalidFile, "cannot open", [&] { decompiler.decompile((work / "none").string(), 0); });
    fails("a directory", ErrorCode::InvalidFile, "", [&] { decompiler.decompile(work.string(), 0); });
    fails("not ELF", ErrorCode::InvalidFile, "not an ELF file", [&] { decompiler.decompile((work / "text").string(), 0); });
    fails("a truncated file", ErrorCode::InvalidFile, "damaged",
          [&] { decompiler.decompile((work / "truncated.elf").string(), 0x402000); });
    const auto patched = [&](const char* name, std::vector<std::pair<size_t, std::string>> patches) {
        const std::string path = (work / name).string();
        fs::copy_file(elf, path);
        std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
        for (const auto& patch : patches) file.seekp(patch.first).write(patch.second.data(), patch.second.size());
        return path;
    };
    const auto refuses = [&](const std::string& name, const std::string& reason, const std::string& path) {
        fails(name, ErrorCode::InvalidFile, reason, [&] { decompiler.decompile(path, 0x402000); });
    };
    const std::string two(2, '\0');
    refuses("an unknown class", "its class", patched("class.elf", {{4, "\x07"}}));
    refuses("an unknown byte order", "its byte order", patched("order.elf", {{5, "\x07"}}));
    refuses("an unknown processor", "processor", patched("machine.elf", {{18, "\xff\xff"}}));
    refuses("no header tables", "describes memory", patched("headers.elf", {{56, two}, {60, two}}));
    refuses("program headers of the wrong size", "wrong size", patched("entry.elf", {{54, "\x07"}}));
    fails("an unmapped address", ErrorCode::InvalidAddress, "not in executable memory",
          [&] { decompiler.decompile(elf, 0x7fffffff0000); });
    fails("address 0", ErrorCode::InvalidAddress, "not in executable memory", [&] { decompiler.decompile(elf, 0); });
    test("the object works after errors", decompiler.decompile(elf, addresses[0]).c == texts[0]);

    std::vector<std::string> threadTexts(8);
    std::vector<std::thread> threads;
    for (size_t i = 0; i < threadTexts.size(); ++i)
        threads.emplace_back([&, i] {
            for (int round = 0; round < 3; ++round)
                threadTexts[i] = (i % 2 ? decompiler : second).decompile(elf, addresses[i % texts.size()]).c;
        });
    for (auto& thread : threads) thread.join();
    bool same = true;
    for (size_t i = 0; i < threadTexts.size(); ++i) same = same && threadTexts[i] == texts[i % texts.size()];
    test("eight threads get the same texts", same);

    test("the environment made the engine write no file", !fs::exists(debugLog) &&
             std::distance(fs::directory_iterator(index), fs::directory_iterator()) == 1);

    // fork() while another thread is inside a call: the child must get an error, not a deadlock.
    std::thread busy([&] {
        for (int round = 0; round < 20; ++round) decompiler.decompile(elf, addresses[0]);
    });
    int refused = 0;
    for (int i = 0; i < 20; ++i) {
        const pid_t child = fork();
        if (child == 0) {
            alarm(10);
            int errors = 0;
            try { enigma::Decompiler{}; } catch (const enigma::Error& e) { errors += e.code() == ErrorCode::Failed; }
            try { decompiler.decompile(elf, addresses[0]); } catch (const enigma::Error& e) {
                errors += std::string(e.what()).find("exec()") != std::string::npos;
            }
            _exit(errors);
        }
        int status = 0;
        waitpid(child, &status, 0);
        refused += WIFEXITED(status) && WEXITSTATUS(status) == 2;
    }
    busy.join();
    test("forked children are refused: " + std::to_string(refused) + " of 20", refused == 20);
    std::fflush(stdout);
    test("standard output is empty", fs::file_size(descriptorOutput) == 0);
    std::cout.rdbuf(original);
    test("nothing was written to std::cout", standardOutput.str().empty());
    std::fprintf(stderr, "%d/%d tests passed\n", passed, total);
    return passed == total ? 0 : 1;
}
