#pragma once

#include <string>
#include <vector>
#include <filesystem>

namespace DragonNest {

enum class FilenameEncoding {
    Auto,
    Utf8,
    CP949,      // Korean (EUC-KR / Unified Hangul Code)
    CP936,      // Simplified Chinese (GBK)
    CP950,      // Traditional Chinese (Big5)
    SystemAcp   // OS default ANSI code page fallback
};

/**
 * Parses a user-specified encoding name (e.g. "auto", "utf8", "cp949", "cp936", "cp950").
 * Returns FilenameEncoding::Auto if unrecognized.
 */
bool TryParseFilenameEncoding(const std::string& name, FilenameEncoding& outEncoding);

/**
 * Returns a human-readable label for a FilenameEncoding.
 */
const char* FilenameEncodingName(FilenameEncoding enc);

/**
 * Lossless UTF-8 <-> std::filesystem::path conversions across Windows and POSIX.
 */
std::string PathToUtf8(const std::filesystem::path& p);
std::filesystem::path Utf8ToPath(const std::string& utf8);

/**
 * UTF-8 validation and inspection utilities.
 */
bool IsPureAscii(const std::string& s);
bool IsValidUtf8(const std::string& s);
bool HasUtf8CjkOrHangul(const std::string& utf8);

/**
 * Converts between raw bytes in a given encoding and UTF-8.
 */
bool DecodeToUtf8(const std::string& raw, FilenameEncoding enc, std::string& outUtf8);
bool EncodeFromUtf8(const std::string& utf8, FilenameEncoding enc, std::string& outRaw);

/**
 * Detects the dominant filename encoding across an archive's entry table.
 */
FilenameEncoding DetectArchiveFilenameEncoding(const std::vector<std::string>& rawFilenames);

/**
 * Decodes a single raw PAK entry filename to UTF-8 using the archive's detected encoding
 * (with optional per-entry fallback for mixed-encoding archives in Auto mode).
 */
std::string DecodePakFilename(
    const std::string& raw,
    FilenameEncoding archiveEnc,
    bool allowFallback = true
);

/**
 * Chooses the best archive encoding when packing UTF-8 relative paths.
 * Prefers native Dragon Nest code pages (CP949 for Korean, CP936/CP950 for Chinese)
 * when lossless so game clients can read the packed archive, falling back to UTF-8
 * if paths mix incompatible scripts or require full Unicode.
 */
FilenameEncoding ChoosePackFilenameEncoding(
    const std::vector<std::string>& utf8RelPaths,
    FilenameEncoding requested = FilenameEncoding::Auto
);

/**
 * Encodes a UTF-8 relative path into the target PAK entry encoding.
 * Falls back to UTF-8 if the target DBCS code page cannot represent a character.
 */
std::string EncodePakFilename(
    const std::string& utf8RelPath,
    FilenameEncoding enc,
    bool* outUsedFallback = nullptr
);

/**
 * Console and command-line Unicode I/O helpers.
 */
void InitConsoleUtf8();
std::vector<std::string> GetCommandLineArgsUtf8(int argc, char* argv[]);
void PrintOut(const std::string& utf8);
void PrintErr(const std::string& utf8);
bool ReadConsoleLineUtf8(std::string& outUtf8);

} // namespace DragonNest
