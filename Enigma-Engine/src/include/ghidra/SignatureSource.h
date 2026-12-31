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
    ANALYSIS          = 6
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
        default:                                  return "DEFAULT";
    }
}

inline bool signatureSourceOutranks(SignatureSource candidate, SignatureSource existing) {
    return static_cast<uint8_t>(candidate) > static_cast<uint8_t>(existing);
}

/// Somebody has declared it: debug information or the user. Names and tables of library functions only suggest one.
inline bool isDeclaredSignature(SignatureSource source) {
    return source == SignatureSource::DWARF || source == SignatureSource::PDB || source == SignatureSource::USER;
}

} // namespace ghidra
