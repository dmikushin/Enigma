// demangledPath() against the names Ghidra 12.1.2 gives the same symbols.
#include "ghidra/DemangledName.h"

#include <iostream>
#include <string>
#include <vector>

struct Case { const char* mangled; std::vector<std::string> path; };

static const Case cases[] = {
    {"_ZGVZN4fusa8FsdbExpr11checkResultEcE13printMismatch",
     {"fusa", "FsdbExpr", "checkResult(char)", "printMismatch"}},
    {"_ZGVZL39Module_getExtractDutConstraintsPropertyPK9VirModuleE8propType",
     {"Module_getExtractDutConstraintsProperty(VirModule_const*)", "propType"}},
    {"_ZTv0_n24_NSiD0Ev",
     {"std", "istream", "~istream"}},
    {"_ZTv0_n56_N4cell4CellD1Ev",
     {"cell", "Cell", "~Cell"}},
    {"_Znwm",
     {"operator.new"}},
    {"_Znam",
     {"operator.new[]"}},
    {"_ZNSolsEi",
     {"std", "ostream", "operator<<"}},
    {"_ZN6rInt64lsEj",
     {"rInt64", "operator<<"}},
    {"_ZN2BDclEv",
     {"BD", "operator()"}},
    {"_ZN3hil6EExprIclEv",
     {"hil", "EExprI", "operator()"}},
    {"_ZNK6google8protobuf11StringPieceixEl",
     {"google", "protobuf", "StringPiece", "operator[]"}},
    {"_ZN6PtrMapIP16ElPartitionGroupP6DlistLI4StmtEEixERKS1_",
     {"PtrMap<ElPartitionGroup*,DlistL<Stmt>*>", "operator[]"}},
    {"_ZNKSo6sentrycvbEv",
     {"std", "ostream", "sentry", "operator.cast.to.bool"}},
    {"_ZN12_GLOBAL__N_11VIhLb1EE4setDEy",
     {"(anonymous_namespace)", "V<unsigned_char,true>", "setD"}},
    {"_ZN12_GLOBAL__N_111LazyContextD0Ev",
     {"(anonymous_namespace)", "LazyContext", "~LazyContext"}},
    {"_Z12getStateNameB5cxx11i",
     {"getStateName[abi:cxx11]"}},
    {"_Z11GetFilePathB5cxx11PKcS0_",
     {"GetFilePath[abi:cxx11]"}},
    {"_ZL8getFnStrj.cold",
     {"getFnStr"}},
    {"_ZN7itv_setanERS_.cold",
     {"itv_set", "operator&"}},
    {"_ZNKSs4sizeEv",
     {"std", "string", "size"}},
    {"_ZNKSs4findEcm",
     {"std", "string", "find"}},
    {"_ZNSt19basic_ostringstreamIcSt11char_traitsIcESaIcEED2Ev",
     {"std", "ostringstream", "~ostringstream"}},
    {"_ZNKSt19basic_ostringstreamIwSt11char_traitsIwESaIwEE5rdbufEv",
     {"std", "wostringstream", "rdbuf"}},
    {"_ZNSt8messagesIwED2Ev",
     {"std", "messages<wchar_t>", "~messages"}},
    {"_ZNKSt8numpunctIwE12do_falsenameEv",
     {"std", "numpunct<wchar_t>", "do_falsename"}},
    {"_ZN8vcs_llvm15handleErrorImplIZNS_16errorToErrorCodeENS_5ErrorEEUlRKNS_13ErrorInfoBaseEE_JEEES1_St10unique_ptrIS2_St14default_deleteIS2_EEOT_DpOT0_.cold",
     {"vcs_llvm", "handleErrorImpl<vcs_llvm::errorToErrorCode(vcs_llvm::Error)::{lambda(vcs_llvm::ErrorInfoBase_const&)#1}>"}},
    {"_ZSt10__do_visitIvZNSt8__detail9__variant16_Variant_storageILb0EJN8analyzer6RangesENS3_5ValueEEE8_M_resetEvEUlOT_E_JRSt7variantIJS4_S5_EEEEDcOT0_DpOT1_.constprop.0",
     {"std", "__do_visit<void,std::__detail::__variant::_Variant_storage<false,analyzer::Ranges,analyzer::Value>::_M_reset()::{lambda(auto:1&&)#1},std::variant<analyzer::Ranges,analyzer::Value>&>"}},
    {"_Z25cdc_parser_set_create_cdcPFviiE",
     {"cdc_parser_set_create_cdc"}},
    {"_Z10deepDeleteP9HashGroupI6SlistLI12XModInstanceEPFmPKS1_EPFbS4_S4_EE",
     {"deepDelete"}},
    {"_ZN12_GLOBAL__N_1L11getHierNameEjb",
     {"(anonymous_namespace)", "getHierName"}},
    {"_ZN12_GLOBAL__N_112CheckOobInfoD2Ev",
     {"(anonymous_namespace)", "CheckOobInfo", "~CheckOobInfo"}},
    {"_ZN7IVectorIPS_IciEiE4pushERKS1_",
     {"IVector<IVector<char,int>*,int>", "push"}},
    {"_ZN7IVectorIP5IBExpiE4pushERKS1_",
     {"IVector<IBExp*,int>", "push"}},
    {"_ZNSt16_Sp_counted_baseILN9__gnu_cxx12_Lock_policyE2EE10_M_releaseEv",
     {"std", "_Sp_counted_base<(__gnu_cxx::_Lock_policy)2>", "_M_release"}},
    {"_ZNSt16_Sp_counted_baseILN9__gnu_cxx12_Lock_policyE2EE24_M_release_last_use_coldEv",
     {"std", "_Sp_counted_base<(__gnu_cxx::_Lock_policy)2>", "_M_release_last_use_cold"}},
    {"_Z13FGP_execTransILb1EEvj",
     {"FGP_execTrans<true>"}},
    {"_Z16FGP_execMpEventsILb0EEvj",
     {"FGP_execMpEvents<false>"}},
    {"_ZdaPv",
     {"operator.delete[]"}},
    {"_ZdlPvm",
     {"operator.delete"}},
    {"main", {}},
    {"_Znot_a_name", {}},
};

int main() {
    int failures = 0;
    for (const Case& c : cases) {
        const std::vector<std::string> path = ghidra::demangledPath(c.mangled);
        if (path == c.path) continue;
        ++failures;
        std::cout << "[FAIL] " << c.mangled << "\n";
        for (const std::string& part : path) std::cout << "    " << part << "\n";
    }
    const std::vector<std::pair<std::string, std::string>> printed = {
        {"operator.new", "operator_new"}, {"operator<<", "operator<<"}, {"operator()", "operator()"},
        {"get[abi:cxx11]", "get_abi_cxx11_"}, {"f.part.0", "f_part_0"}, {"~A", "~A"},
        {"g<int(*)(char_const*)>", "g<int(*)(char_const*)>"}, {"$x", "_x"}};
    for (const auto& p : printed)
        if (ghidra::printableName(p.first) != p.second) {
            ++failures;
            std::cout << "[FAIL] printableName(" << p.first << ") = " << ghidra::printableName(p.first) << "\n";
        }
    std::cout << (failures ? "" : "[PASS] all names\n");
    return failures != 0;
}
