// Reads Enigma's model of an ELF file, after its analysis, into the JSONL records ModelDump.java
// writes for Ghidra. SCHEMA.md describes them.
//
//     enigma_model_dump ELF OUT [--trace FILE] [--only|--without LIST] [--native]
//     ... [--bridge ADDRESS MEMBERS XML]
//
// --bridge also decompiles the function at ADDRESS, whose callees in the file MEMBERS take `this`, and
// writes to XML what the decompiler was told of the program; DumpBridge.java does this for Ghidra.
//
// The program is built as api/Decompiler.cpp builds it: loader, FunctionDiscoveryAnalyzer, default
// analyzers. The loop over the analyzers is that of AutoAnalysisManager::analyzeRange, repeated here
// because the manager has no switch for single analyzers and no hook; --native calls the manager's
// own startAnalysis() instead, and both must give the same OUT.
#include <ghidra/AddressSet.h>
#include <ghidra/AddressSpace.h>
#include <ghidra/AnalysisScheduler.h>
#include <ghidra/AutoAnalysisManager.h>
#include <ghidra/BinaryLoader.h>
#include <ghidra/Data.h>
#include <ghidra/DataType.h>
#include <ghidra/DecompInterface.h>
#include <ghidra/ExternalManager.h>
#include <ghidra/Function.h>
#include <ghidra/FunctionDiscoveryAnalyzer.h>
#include <ghidra/FunctionIterator.h>
#include <ghidra/FunctionManager.h>
#include <ghidra/FunctionSignature.h>
#include <ghidra/Listing.h>
#include <ghidra/Memory.h>
#include <ghidra/MemoryBlock.h>
#include <ghidra/ProgramAddressFactory.h>
#include <ghidra/ProgramDB.h>
#include <ghidra/PrototypeModel.h>
#include <ghidra/RefType.h>
#include <ghidra/Reference.h>
#include <ghidra/ReferenceManager.h>
#include <ghidra/SignatureSource.h>
#include <ghidra/TaskMonitor.h>
#include <ghidra/Variable.h>
#include <ghidra/storage/FksRepository.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace ghidra;

static std::string hex(uint64_t v) {
    char b[17];
    std::snprintf(b, sizeof b, "%llx", static_cast<unsigned long long>(v));
    return b;
}

static std::string q(const std::string& s) {
    std::string b = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') (b += '\\') += static_cast<char>(c);
        else if (c < 32 || c > 126) {
            char u[7];
            std::snprintf(u, sizeof u, "\\u%04x", c);
            b += u;
        } else b += static_cast<char>(c);
    }
    return b + '"';
}

static std::string flag(bool v) { return v ? "true" : "false"; }

static std::string namespaceOf(const Function* f) {
    std::vector<std::string> names;
    for (const Namespace* ns = f ? f->getParentNamespace() : nullptr; ns && !ns->isGlobal(); ns = ns->getParent())
        names.insert(names.begin(), ns->getName());
    std::string path;
    for (const std::string& part : names) path += (path.empty() ? "" : "::") + part;
    return path;
}

static std::string at(const Address& a) {
    if (!a.isValid()) return "none";
    if (a.isStackAddress()) return "stack:" + std::to_string(a.getOffset());
    if (a.isMemoryAddress() && a.getAddressSpace()->getName() == "ram") return hex(static_cast<uint64_t>(a.getOffset()));
    std::string name = a.getAddressSpace()->getName();
    for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return name + ":" + hex(static_cast<uint64_t>(a.getOffset()));
}

template <class C> static std::string list(const C& items) {
    std::string b = "[";
    for (const std::string& s : items) b += (b.size() > 1 ? "," : "") + q(s);
    return b + "]";
}

template <class C> static std::string joined(const C& items) {
    std::string b;
    for (const std::string& s : items) b += (b.empty() ? "" : "\n") + s;
    return b;
}

// Ghidra has up to three functions for an import: the stub in .plt, a thunk in the EXTERNAL block and the external
// function. Enigma has one, at the stub, marked external: it is keyed by its address like the stub.
static bool placed(const Function* f) { return f->getEntryPoint().isMemoryAddress(); }
static std::string bodyKey(Function* f) { return placed(f) ? at(f->getEntryPoint()) : "external " + f->getName(); }

constexpr const char* GROUPS[] = {"body", "sig", "flags", "refs", "switches", "strings"};
using Groups = std::array<std::string, 6>;
using Snapshot = std::map<std::string, Groups>;

class Model {
public:
    explicit Model(ProgramDB& p) : p_(p) {}

    // The references and data of this moment, in the order of their addresses.
    void index() {
        refs_.clear();
        data_.clear();
        for (Reference* r : p_.getReferenceManager()->getAllReferences())
            if (r && r->getFromAddress().isMemoryAddress())
                refs_.emplace(static_cast<uint64_t>(r->getFromAddress().getOffset()), r);
        for (Data* d : p_.getListing()->getAllData())
            if (d) data_[static_cast<uint64_t>(d->getAddress().getOffset())] = d;
    }

    // OperandReferenceAnalyzer defines strings as data without a type (createData(target, nullptr,
    // length)); no other analyzer of an ELF file makes data without a type.
    static bool isString(const Data* d) { return !d->getDataType() || d->isString() || d->isUnicode(); }

    std::string stringFields(const Data* d) const {
        std::vector<uint8_t> raw(static_cast<size_t>(std::max(0, d->getLength())));
        const int got = raw.empty() ? 0 : p_.getMemory()->getBytes(d->getAddress(), raw.data(), static_cast<int>(raw.size()));
        raw.resize(static_cast<size_t>(std::max(0, got)));
        while (!raw.empty() && !raw.back()) raw.pop_back();
        uint64_t h = 0xcbf29ce484222325ull;
        for (uint8_t c : raw) h = (h ^ c) * 0x100000001b3ull;
        char text[17];
        std::snprintf(text, sizeof text, "%016llx", static_cast<unsigned long long>(h));
        return "\"at\":" + q(at(d->getAddress())) + ",\"len\":" + std::to_string(d->getLength()) + ",\"hash\":" + q(text) +
               ",\"dt\":" + q(d->getDataType() ? d->getDataType()->getName() : "<null>");
    }

    Groups function(Function* f) const {
        Groups g;
        const std::string e = at(f->getEntryPoint());
        const AddressSet& body = f->getBody();
        g[0] = "\"min\":" + q(at(body.getMinAddress())) + ",\"max\":" + q(at(body.getMaxAddress())) + ",\"size\":" +
               std::to_string(body.getNumAddresses()) + ",\"ranges\":" + std::to_string(body.getNumAddressRanges());
        std::vector<std::string> types, storage;
        for (Variable* a : f->getParameters()) {
            types.push_back(a && a->getDataType() ? a->getDataType()->getDisplayName() : "<null>");
            storage.push_back(a ? a->getVariableStorage().toString() : "<null>");
        }
        const FunctionSignature* s = f->getSignature();
        // An unset field is a null pointer here and "undefined"/"unknown" in Ghidra.
        g[1] = "\"name\":" + q(f->getName()) + ",\"namespace\":" + q(namespaceOf(f)) + ",\"nparams\":" + std::to_string(types.size()) + ",\"params\":" + list(types) +
               ",\"storage\":" + list(storage) + ",\"ret\":" + q(f->getReturnType() ? f->getReturnType()->getDisplayName() : "undefined") +
               ",\"cc\":" + q(f->getCallingConvention() ? f->getCallingConvention()->getName() : "unknown") +
               ",\"varargs\":" + flag(s && s->hasVarArgs()) + ",\"src\":" + q(ghidraSourceTypeName(f->getSignatureSource()));
        Function* thunked = f->isThunk() ? f->getThunkedFunction() : nullptr;
        Function* last = f;
        for (int i = 0; i < 16 && last->isThunk() && last->getThunkedFunction(); ++i) last = last->getThunkedFunction();
        std::string library;
        if (auto* external = p_.getExternalManager()) {
            auto* location = external->getExternalLocation(last->getEntryPoint());
            if (!location) location = external->getExternalLocation(static_cast<Symbol*>(last));
            if (location) library = location->getLibraryName();
        }
        // The model has no field for custom storage: null.
        g[2] = "\"noreturn\":" + flag(f->hasNoReturn()) + ",\"thunk\":" + flag(f->isThunk()) + ",\"thunked\":" +
               q(!thunked ? "" : thunked->isExternal() ? "external " + thunked->getName() : at(thunked->getEntryPoint())) +
               ",\"inline\":" + flag(f->isInline()) + ",\"custom\":null,\"external\":" + flag(static_cast<const Function*>(f)->isExternal()) +
               ",\"library\":" + q(library) + ",\"fixup\":" + q(f->getCallFixup());
        if (!placed(f)) return g;

        std::set<std::string> refs, strings, switches;
        std::unique_ptr<AddressRangeIterator> ranges(body.getAddressRanges());
        while (ranges && ranges->hasNext()) {
            const AddressRange range = ranges->next();
            auto it = refs_.lower_bound(static_cast<uint64_t>(range.getMinAddress().getOffset()));
            const auto end = refs_.upper_bound(static_cast<uint64_t>(range.getMaxAddress().getOffset()));
            while (it != end) {
                const uint64_t from = it->first;
                std::set<std::string> targets;
                for (; it != end && it->first == from; ++it) {
                    const Reference* r = it->second;
                    const RefType* kind = r->getReferenceType();
                    if (!kind) {
                        refs.insert("{\"k\":\"ref\",\"fn\":" + q(e) + ",\"from\":" + q(hex(from)) + ",\"to\":" + q(at(r->getToAddress())) +
                                    ",\"kind\":\"<null>\",\"op\":" + std::to_string(r->getOperandIndex()) + "}");
                        continue;
                    }
                    if (*kind == RefTypes::COMPUTED_JUMP) targets.insert(at(r->getToAddress()));
                    if (!kind->isData()) continue;
                    refs.insert("{\"k\":\"ref\",\"fn\":" + q(e) + ",\"from\":" + q(hex(from)) + ",\"to\":" + q(at(r->getToAddress())) +
                                ",\"kind\":" + q(kind->getName()) + ",\"op\":" + std::to_string(r->getOperandIndex()) + "}");
                    if (!r->getToAddress().isMemoryAddress()) continue;
                    const uint64_t to = static_cast<uint64_t>(r->getToAddress().getOffset());
                    auto d = data_.upper_bound(to);
                    if (d == data_.begin()) continue;
                    --d;
                    if (to < d->first + static_cast<uint64_t>(std::max(1, d->second->getLength())) && isString(d->second))
                        strings.insert("{\"k\":\"str\",\"fn\":" + q(e) + ",\"from\":" + q(hex(from)) + "," + stringFields(d->second) + "}");
                }
                // The model keeps the targets of a table and neither its address nor its number of entries.
                if (targets.size() >= 2)
                    switches.insert("{\"k\":\"sw\",\"fn\":" + q(e) + ",\"at\":" + q(hex(from)) +
                                    ",\"base\":null,\"cases\":null,\"default\":null,\"targets\":" + list(targets) + "}");
            }
        }
        g[3] = joined(refs);
        g[4] = joined(switches);
        g[5] = joined(strings);
        return g;
    }

    std::vector<Function*> functions() const {
        std::vector<Function*> all;
        for (FunctionIterator it = p_.getFunctionManager()->getFunctions(true); it.hasNext();)
            if (Function* f = it.next()) all.push_back(f);
        return all;
    }

    Snapshot snapshot() {
        index();
        Snapshot s;
        for (Function* f : functions()) s[bodyKey(f)] = function(f);
        return s;
    }

    void dump(std::ostream& out) {
        index();
        out << "{\"k\":\"meta\",\"side\":\"enigma\",\"program\":" << q(p_.getName()) << ",\"base\":" << q(at(p_.getImageBase()))
            << ",\"language\":" << q(p_.getArchitectureId()) << ",\"instructions\":" << p_.getListing()->getInstructionCount() << "}\n";
        for (MemoryBlock* b : p_.getMemory()->getBlocks())
            if (b)
                out << "{\"k\":\"blk\",\"name\":" << q(b->getName()) << ",\"start\":" << q(at(b->getStart())) << ",\"end\":" << q(at(b->getEnd()))
                    << ",\"perm\":" << q(std::string(b->isRead() ? "r" : "-") + (b->isWrite() ? "w" : "-") + (b->isExecute() ? "x" : "-"))
                    << ",\"init\":" << flag(b->isInitialized()) << "}\n";
        for (Function* f : functions()) {
            const Groups g = function(f);
            out << "{\"k\":\"fn\",\"entry\":" << q(bodyKey(f)) << "," << g[0] << "," << g[1] << "," << g[2] << "}\n";
            for (int i = 3; i < 6; ++i)
                if (!g[i].empty()) out << g[i] << "\n";
        }
        for (const auto& [address, d] : data_)
            if (isString(d)) out << "{\"k\":\"sdata\"," << stringFields(d) << "}\n";
    }

private:
    ProgramDB& p_;
    std::multimap<uint64_t, Reference*> refs_;
    std::map<uint64_t, Data*> data_;
};

class Trace {
public:
    Trace(Model& m, const std::string& path) : model_(m), out_(path) {}
    void mark(const std::string& who) {
        Snapshot now = model_.snapshot();
        std::set<std::string> keys;
        for (const auto& [k, g] : last_) keys.insert(k);
        for (const auto& [k, g] : now) keys.insert(k);
        static const Groups none;
        for (const std::string& k : keys) {
            const auto a = last_.find(k), b = now.find(k);
            std::vector<std::string> groups;
            if (a == last_.end()) groups.push_back("+created");
            if (b == now.end()) groups.push_back("-removed");
            for (int i = 0; i < 6; ++i)
                if ((a == last_.end() ? none : a->second)[i] != (b == now.end() ? none : b->second)[i]) groups.push_back(GROUPS[i]);
            if (!groups.empty())
                out_ << "{\"k\":\"chg\",\"an\":" << q(who) << ",\"seq\":" << seq_ << ",\"fn\":" << q(k) << ",\"groups\":" << list(groups) << "}\n";
        }
        ++seq_;
        last_ = std::move(now);
        out_.flush();
    }
    std::ostream& out() { return out_; }

private:
    Model& model_;
    std::ofstream out_;
    Snapshot last_;
    int seq_ = 0;
};

int main(int argc, char** argv) {
    std::string elf, target, trace, mode, listFile, function, memberFile, bridge, typesFile;
    bool native = false, usage = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--native") native = true;
        else if (a == "--trace" && i + 1 < argc) trace = argv[++i];
        else if ((a == "--only" || a == "--without") && i + 1 < argc) mode = a.substr(2), listFile = argv[++i];
        else if (a == "--bridge" && i + 3 < argc) function = argv[++i], memberFile = argv[++i], bridge = argv[++i];
        else if (a == "--types" && i + 1 < argc) typesFile = argv[++i];
        else if (a[0] == '-') usage = true;
        else if (elf.empty()) elf = a;
        else if (target.empty()) target = a;
        else usage = true;
    }
    if (usage || target.empty() || (native && (!trace.empty() || !mode.empty()))) {
        std::cerr << "usage: enigma_model_dump ELF OUT [--trace FILE] [--only|--without LIST] [--types FILE] | --native\n";
        return 2;
    }
    std::set<std::string> listed;
    if (!listFile.empty()) {
        std::ifstream file(listFile);
        if (!file) { std::cerr << "enigma_model_dump: cannot read " << listFile << "\n"; return 1; }
        for (std::string line; std::getline(file, line);) listed.insert(line);
    }

    storage::FksRepository::disableIndex();
    if (!DecompInterface::initializeLibrary()) { std::cerr << "enigma_model_dump: no SLEIGH specifications\n"; return 1; }
    auto loader = createLoader();
    if (!loader || !loader->load(elf)) { std::cerr << "enigma_model_dump: the loader cannot read " << elf << "\n"; return 1; }
    GenericAddressSpace ram("ram", 64, AddressSpace::TYPE_RAM, 1);
    ProgramDB program(elf, nullptr, nullptr);
    auto* spaces = dynamic_cast<ProgramAddressFactory*>(program.getAddressFactory());
    spaces->addAddressSpace(&ram);
    spaces->setDefaultSpace(&ram);
    if (!loader->populateProgram(&program)) { std::cerr << "enigma_model_dump: the loader cannot build a program\n"; return 1; }

    Model model(program);
    std::unique_ptr<Trace> changes(trace.empty() ? nullptr : new Trace(model, trace));
    if (changes) changes->mark("<loader>");
    FunctionDiscoveryOptions options;
    options.includeExternalInFunctionManager = true;
    FunctionDiscoveryAnalyzer discovery(options);
    discovery.analyzeLoader(*loader);
    discovery.applyTo(*program.getFunctionManager(), &ram);
    if (changes) changes->mark("<FunctionDiscoveryAnalyzer::applyTo>");

    StubTaskMonitor monitor;
    AutoAnalysisManager analysis(&program);
    analysis.initializeDefaultAnalyzers();
    if (native) {
        analysis.startAnalysis(&monitor);
        analysis.waitForAnalysis(0, &monitor);
    } else {
        AddressSet everything;
        for (MemoryBlock* block : program.getMemory()->getBlocks())
            if (block && block->getSize() > 0) everything.addRange(block->getStart(), block->getEnd());
        std::set<std::string> known;
        for (AnalyzerType type : {AnalyzerType::BYTE_ANALYZER, AnalyzerType::INSTRUCTION_ANALYZER, AnalyzerType::FUNCTION_ANALYZER,
                                  AnalyzerType::FUNCTION_MODIFIERS_ANALYZER, AnalyzerType::FUNCTION_SIGNATURES_ANALYZER,
                                  AnalyzerType::DATA_ANALYZER})
            for (const auto& scheduler : analysis.getTaskList(type)->getSchedulers()) {
                Analyzer* a = scheduler->getAnalyzer();
                const std::string name = a->getName();
                known.insert(name);
                bool runs = false;
                try { runs = a->canAnalyze(&program) && a->getDefaultEnablement(&program); } catch (...) {}
                const bool wanted = runs && (mode.empty() || (listed.count(name) != 0) == (mode == "only"));
                if (changes)
                    changes->out() << "{\"k\":\"an\",\"name\":" << q(name) << ",\"default\":" << flag(runs) << ",\"enabled\":" << flag(wanted)
                                   << ",\"type\":" << q(analyzerTypeName(type)) << ",\"priority\":" << scheduler->getPriorityValue() << "}\n";
                if (!wanted) continue;
                scheduler->added(everything);
                scheduler->runAnalyzer(&program, &monitor, analysis.getMessageLog());
                if (changes) changes->mark(name);
            }
        for (const std::string& name : listed)
            if (!known.count(name)) std::cerr << "enigma_model_dump: there is no analyzer '" << name << "'\n";
        analysis.waitForAnalysis(0, &monitor);
        if (changes) changes->mark("<queue after the analyzers>");
        program.setAnalyzed(true);
    }
    std::cerr << analysis.getMessageLog().toString() << "\n";
    std::ofstream out(target);
    model.dump(out);
    out.close();
    if (!out) { std::cerr << "enigma_model_dump: cannot write " << target << "\n"; return 1; }
    if (!typesFile.empty()) {
        std::vector<DataType*> allTypes = program.getDataTypeManager()->getDataTypes();
        std::sort(allTypes.begin(), allTypes.end(), [](DataType* a, DataType* b) {
            if (a->getPathName() != b->getPathName()) return a->getPathName() < b->getPathName();
            return a->getName() < b->getName();
        });
        std::ofstream tout(typesFile);
        for (DataType* dt : allTypes)
            if (dt)
                tout << "{\"k\":\"typ\",\"path\":" << q(dt->getPathName()) << ",\"name\":" << q(dt->getName())
                     << ",\"length\":" << dt->getLength() << "}\n";
        tout.close();
        if (!tout) { std::cerr << "enigma_model_dump: cannot write " << typesFile << "\n"; return 1; }
    }
    if (!bridge.empty()) {
        const Address entry(&ram, static_cast<int64_t>(std::stoull(function, nullptr, 16)));
        std::ifstream file(memberFile);
        std::set<uint64_t> members;
        for (std::string line; std::getline(file, line);) members.insert(std::stoull(line, nullptr, 16));
        DecompInterface decompiler;
        decompiler.setMemberFunctions(members);
        if (!decompiler.openProgram(&program) || !decompiler.decompileFunction(entry, &monitor).decompiled) {
            std::cerr << "enigma_model_dump: nothing decompiled at " << function << ": " << monitor.getMessage() << "\n";
            return 1;
        }
        std::ofstream(bridge) << decompiler.encodeState();
    }
    return 0;
}
