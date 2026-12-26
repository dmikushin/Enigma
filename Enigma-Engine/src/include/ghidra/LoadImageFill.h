#pragma once

#include <cstring>
#include <sstream>

#include <loadimage.hh>

namespace ghidra {

/// Finish a LoadImage::loadFill() call that found `available` of the `size` requested bytes.
/// The contract is that of RawLoadImage::loadFill: a read that begins at an existing byte is
/// padded with zeros, a read that begins where there is no memory throws DataUnavailError.
/// Zeros in place of the exception would be decoded as instructions and jump table entries.
inline void finishLoadFill(ghidra_decompiler::uint1* ptr, ghidra_decompiler::int4 size,
                           ghidra_decompiler::int4 available, const ghidra_decompiler::Address& addr) {
    if (available <= 0 && size > 0) {
        std::ostringstream message;
        message << "Unable to load " << size << " bytes at " << addr.getShortcut();
        addr.printRaw(message);
        throw ghidra_decompiler::DataUnavailError(message.str());
    }
    if (available < size) std::memset(ptr + available, 0, static_cast<size_t>(size - available));
}

} // namespace ghidra
