/* ###
 * IP: GHIDRA
 *
 * FksRepository — path helpers for the FKS directory layout.
 */
#pragma once

#include <string>

namespace ghidra {
namespace storage {

class FksRepository {
public:
    static std::string getFksDir(const std::string& installRoot);
    static std::string getIndexDir(const std::string& fksDir);
    static std::string getManifestPath(const std::string& fksDir);
    static bool ensureIndexDir(const std::string& fksDir);
    static std::string getFksDirFromEnv();
    /// Make the analyzers of this process work without a function-name index, whatever
    /// ENIGMA_FKS_DIR says. An index can change names, gets a lock file, and kills the
    /// process with SIGBUS when data.mdb is cut off; an embedding program wants none of it.
    static void disableIndex();
    static bool isIndexDisabled();
};

} // namespace storage
} // namespace ghidra
