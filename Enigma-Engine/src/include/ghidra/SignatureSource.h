#pragma once

#include <string>

namespace ghidra {

enum class SignatureSource : uint8_t {
    UNKNOWN           = 0,
    IMPORT_HEURISTIC  = 1,
    KNOWN_LIBRARY     = 2,
    PDB               = 3,
    DWARF             = 4,
    USER              = 5,
    ANALYSIS          = 6,
    IMPORTED          = 7
};

inline const char* signatureSourceName(SignatureSource s) {
    switch (s) {
        case SignatureSource::UNKNOWN:           return "unknown";
        case SignatureSource::IMPORT_HEURISTIC:   return "import_heuristic";
        case SignatureSource::KNOWN_LIBRARY:      return "known_library";
        case SignatureSource::PDB:                return "pdb";
        case SignatureSource::DWARF:              return "dwarf";
        case SignatureSource::USER:               return "user";
        case SignatureSource::ANALYSIS:           return "analysis";
        case SignatureSource::IMPORTED:           return "IMPORTED";
        default:                                  return "invalid";
    }
}

/// The name Ghidra's SourceType has for the same origin (its model dump writes src).
inline const char* ghidraSourceTypeName(SignatureSource s) {
    switch (s) {
        case SignatureSource::UNKNOWN:           return "DEFAULT";
        case SignatureSource::IMPORT_HEURISTIC:   return "ANALYSIS";
        case SignatureSource::KNOWN_LIBRARY:      return "IMPORTED";
        case SignatureSource::PDB:                return "IMPORTED";
        case SignatureSource::DWARF:              return "IMPORTED";
        case SignatureSource::USER:               return "USER_DEFINED";
        case SignatureSource::ANALYSIS:           return "ANALYSIS";
        case SignatureSource::IMPORTED:           return "IMPORTED";
        default:                                  return "DEFAULT";
    }
}

/// Precedence of the sources in Ghidra's SourceType order for the same kinds: the demangled
/// signature's IMPORT_HEURISTIC and the general ANALYSIS sit below the library tables
/// (KNOWN_LIBRARY and the archive's IMPORTED); the declared sources PDB, DWARF and USER sit
/// above them (Ghidra: DEFAULT < ANALYSIS < IMPORTED < USER_DEFINED). The enum values
/// themselves are the persisted ones and stay unchanged.
inline int signatureSourceRank(SignatureSource s) {
    switch (s) {
        case SignatureSource::UNKNOWN:           return 0;
        case SignatureSource::IMPORT_HEURISTIC:  return 1;
        case SignatureSource::ANALYSIS:          return 2;
        case SignatureSource::KNOWN_LIBRARY:     return 3;
        case SignatureSource::IMPORTED:          return 4;
        case SignatureSource::PDB:               return 5;
        case SignatureSource::DWARF:             return 6;
        case SignatureSource::USER:              return 7;
    }
    return -1;
}

inline bool signatureSourceOutranks(SignatureSource candidate, SignatureSource existing) {
    return signatureSourceRank(candidate) > signatureSourceRank(existing);
}

/// Somebody has declared it: debug information or the user. Names and tables of library functions only suggest one.
inline bool isDeclaredSignature(SignatureSource source) {
    return source == SignatureSource::DWARF || source == SignatureSource::PDB || source == SignatureSource::USER;
}

} // namespace ghidra
