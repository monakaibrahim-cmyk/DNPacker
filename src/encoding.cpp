#include "encoding.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <iostream>
#include <limits>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#else
#include <cerrno>
#include <iconv.h>
#include <langinfo.h>
#endif

namespace fs = std::filesystem;

namespace DragonNest {

namespace {

constexpr double kInvalidScore = -100000.0;
constexpr double kArchiveEntryMinScore = -30.0;

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

bool DecodeUtf8CodePoints(const std::string& utf8, std::vector<uint32_t>& outCodePoints) {
    outCodePoints.clear();
    const size_t n = utf8.size();
    size_t i = 0;

    while (i < n) {
        const uint8_t b0 = static_cast<uint8_t>(utf8[i]);
        if (b0 < 0x80) {
            outCodePoints.push_back(b0);
            i += 1;
            continue;
        }

        uint32_t cp = 0;
        size_t len = 0;
        uint32_t minCp = 0;

        if ((b0 & 0xE0) == 0xC0) {
            len = 2;
            cp = b0 & 0x1F;
            minCp = 0x80;
        } else if ((b0 & 0xF0) == 0xE0) {
            len = 3;
            cp = b0 & 0x0F;
            minCp = 0x800;
        } else if ((b0 & 0xF8) == 0xF0) {
            len = 4;
            cp = b0 & 0x07;
            minCp = 0x10000;
        } else {
            return false;
        }

        if (i + len > n) {
            return false;
        }

        for (size_t j = 1; j < len; ++j) {
            const uint8_t bx = static_cast<uint8_t>(utf8[i + j]);
            if ((bx & 0xC0) != 0x80) {
                return false;
            }
            cp = (cp << 6) | (bx & 0x3F);
        }

        if (cp < minCp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            return false;
        }

        outCodePoints.push_back(cp);
        i += len;
    }

    return true;
}

bool IsPuaOrReplacement(uint32_t cp) {
    return cp == 0xFFFD || (cp >= 0xE000 && cp <= 0xF8FF);
}

bool IsHangulSyllable(uint32_t cp) {
    return cp >= 0xAC00 && cp <= 0xD7A3;
}

bool IsHangulAny(uint32_t cp) {
    return IsHangulSyllable(cp) ||
           (cp >= 0x3130 && cp <= 0x318F) ||
           (cp >= 0x1100 && cp <= 0x11FF);
}

bool IsCjkIdeograph(uint32_t cp) {
    return (cp >= 0x4E00 && cp <= 0x9FFF) ||
           (cp >= 0x3400 && cp <= 0x4DBF) ||
           (cp >= 0xF900 && cp <= 0xFAFF) ||
           (cp >= 0x20000 && cp <= 0x2A6DF);
}

bool IsCjkOrHangulWideSymbol(uint32_t cp) {
    return IsHangulAny(cp) ||
           IsCjkIdeograph(cp) ||
           (cp >= 0x3000 && cp <= 0x30FF) ||
           (cp >= 0xFF00 && cp <= 0xFFEF);
}

bool ContainsPuaOrReplacement(const std::vector<uint32_t>& cps) {
    for (uint32_t cp : cps) {
        if (IsPuaOrReplacement(cp)) {
            return true;
        }
    }
    return false;
}

double ScoreHangulSyllable(uint32_t cp) {
    const uint32_t idx = cp - 0xAC00;
    const uint32_t ini = idx / (21 * 28);
    const uint32_t med = (idx / 28) % 21;
    const uint32_t fin = idx % 28;

    double score = 7.5;

    // Tense initials (ㄲ, ㄸ, ㅃ, ㅆ, ㅉ) are noticeably rarer in resource names
    if (ini == 1 || ini == 4 || ini == 8 || ini == 10 || ini == 13) {
        score -= 3.5;
    }

    // Rare compound vowels
    if (med == 3 || med == 10) {
        // ㅒ, ㅙ
        score -= 6.0;
    } else if (med == 15) {
        // ㅞ: common without final (퀘, 웨), rare with final
        score -= (fin == 0) ? 1.5 : 5.0;
    } else if (med == 19) {
        // ㅢ: primarily 의, 희, 흰 in modern Korean
        const bool commonUi = ((ini == 11 || ini == 18) && fin == 0) || (ini == 18 && fin == 4);
        if (!commonUi) {
            score -= 6.0;
        }
    } else if (med == 7 || med == 11 || med == 16) {
        // ㅖ, ㅚ, ㅟ
        score -= 1.0;
    }

    // Complex double-consonant or rare final consonants
    if (fin == 2 || fin == 3 || fin == 5 || fin == 6 ||
        (fin >= 9 && fin <= 15) || fin == 18 || fin >= 23) {
        score -= 5.0;
    } else if (fin == 7 || fin == 20 || fin == 22) {
        score -= 2.5;
    }

    // ㅛ / ㅠ paired with uncommon final consonants
    if (med == 12 && fin != 0 && fin != 1 && fin != 21) {
        score -= 5.0;
    } else if (med == 17 && fin != 0 && fin != 4 && fin != 8 && fin != 16 && fin != 21) {
        score -= 4.0;
    }

    return score;
}

#if defined(_WIN32)

UINT ToWin32CodePage(FilenameEncoding enc) {
    switch (enc) {
        case FilenameEncoding::Utf8:      return CP_UTF8;
        case FilenameEncoding::CP949:     return 949;
        case FilenameEncoding::CP936:     return 936;
        case FilenameEncoding::CP950:     return 950;
        case FilenameEncoding::SystemAcp: return CP_ACP;
        case FilenameEncoding::Auto:      return CP_UTF8;
    }
    return CP_UTF8;
}

bool MultiByteToWideWin(const std::string& raw, UINT cp, std::wstring& outWide) {
    outWide.clear();
    if (raw.empty()) {
        return true;
    }
    const int needed = MultiByteToWideChar(
        cp, MB_ERR_INVALID_CHARS, raw.data(), static_cast<int>(raw.size()), nullptr, 0
    );
    if (needed <= 0) {
        return false;
    }
    outWide.resize(static_cast<size_t>(needed));
    const int written = MultiByteToWideChar(
        cp, MB_ERR_INVALID_CHARS, raw.data(), static_cast<int>(raw.size()), outWide.data(), needed
    );
    if (written <= 0) {
        outWide.clear();
        return false;
    }
    return true;
}

bool WideToMultiByteWin(const std::wstring& wide, UINT cp, std::string& outRaw) {
    outRaw.clear();
    if (wide.empty()) {
        return true;
    }

    const DWORD flags = (cp == CP_UTF8) ? 0 : WC_NO_BEST_FIT_CHARS;
    BOOL usedDefaultChar = FALSE;
    BOOL* pUsedDefault = (cp == CP_UTF8) ? nullptr : &usedDefaultChar;

    const int needed = WideCharToMultiByte(
        cp, flags, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, pUsedDefault
    );
    if (needed <= 0 || usedDefaultChar) {
        return false;
    }

    outRaw.resize(static_cast<size_t>(needed));
    usedDefaultChar = FALSE;
    const int written = WideCharToMultiByte(
        cp, flags, wide.data(), static_cast<int>(wide.size()), outRaw.data(), needed, nullptr, pUsedDefault
    );
    if (written <= 0 || usedDefaultChar) {
        outRaw.clear();
        return false;
    }
    return true;
}

void WriteStreamWin(DWORD stdHandleId, std::ostream& fallbackStream, const std::string& utf8) {
    if (utf8.empty()) {
        return;
    }
    fallbackStream.flush();
    HANDLE hOut = GetStdHandle(stdHandleId);
    DWORD mode = 0;
    if (hOut != INVALID_HANDLE_VALUE && hOut != nullptr && GetConsoleMode(hOut, &mode)) {
        std::wstring wide;
        if (MultiByteToWideWin(utf8, CP_UTF8, wide)) {
            DWORD written = 0;
            if (WriteConsoleW(hOut, wide.data(), static_cast<DWORD>(wide.size()), &written, nullptr)) {
                return;
            }
        }
    }
    fallbackStream.write(utf8.data(), static_cast<std::streamsize>(utf8.size()));
}

#else

struct IconvHandle {
    iconv_t cd = reinterpret_cast<iconv_t>(-1);
    IconvHandle(const char* toCode, const char* fromCode)
        : cd(iconv_open(toCode, fromCode)) {}
    ~IconvHandle() {
        if (valid()) {
            iconv_close(cd);
        }
    }
    bool valid() const { return cd != reinterpret_cast<iconv_t>(-1); }
};

bool RunIconv(const char* toCode, const char* fromCode, const std::string& input, std::string& output) {
    output.clear();
    if (input.empty()) {
        return true;
    }

    IconvHandle handle(toCode, fromCode);
    if (!handle.valid()) {
        return false;
    }

    std::string mutableInput = input;
    char* inPtr = mutableInput.data();
    size_t inLeft = mutableInput.size();

    std::string result(std::max<size_t>(input.size() * 2, 32), '\0');
    size_t outOffset = 0;

    while (inLeft > 0) {
        if (outOffset == result.size()) {
            result.resize(result.size() * 2);
        }
        char* outPtr = result.data() + outOffset;
        size_t outLeft = result.size() - outOffset;

        const size_t rc = iconv(handle.cd, &inPtr, &inLeft, &outPtr, &outLeft);
        outOffset = result.size() - outLeft;

        if (rc == static_cast<size_t>(-1)) {
            if (errno == E2BIG) {
                continue;
            }
            return false;
        }
    }

    // Flush shift sequences if any
    for (;;) {
        if (outOffset == result.size()) {
            result.resize(result.size() + 32);
        }
        char* outPtr = result.data() + outOffset;
        size_t outLeft = result.size() - outOffset;
        const size_t rc = iconv(handle.cd, nullptr, nullptr, &outPtr, &outLeft);
        outOffset = result.size() - outLeft;
        if (rc != static_cast<size_t>(-1)) {
            break;
        }
        if (errno == E2BIG) {
            continue;
        }
        return false;
    }

    result.resize(outOffset);
    output = std::move(result);
    return true;
}

std::vector<const char*> IconvCharsetCandidates(FilenameEncoding enc) {
    switch (enc) {
        case FilenameEncoding::Utf8:      return {"UTF-8"};
        case FilenameEncoding::CP949:     return {"CP949", "UHC", "EUC-KR"};
        case FilenameEncoding::CP936:     return {"CP936", "GBK"};
        case FilenameEncoding::CP950:     return {"CP950", "BIG5-HKSCS", "BIG5"};
        case FilenameEncoding::SystemAcp: {
            const char* cs = nl_langinfo(CODESET);
            if (cs && *cs) {
                return {cs, "UTF-8"};
            }
            return {"UTF-8"};
        }
        case FilenameEncoding::Auto:      return {"UTF-8"};
    }
    return {"UTF-8"};
}

#endif

double ScoreRawEntry(const std::string& raw, FilenameEncoding enc) {
    if (IsPureAscii(raw)) {
        return 0.0;
    }

    std::string utf8;
    if (!DecodeToUtf8(raw, enc, utf8)) {
        return kInvalidScore;
    }

    std::vector<uint32_t> cps;
    if (!DecodeUtf8CodePoints(utf8, cps) || ContainsPuaOrReplacement(cps)) {
        return kInvalidScore;
    }

    if (enc == FilenameEncoding::Utf8) {
        double score = 0.0;
        for (uint32_t cp : cps) {
            if (cp < 0x80) {
                continue;
            }
            if (IsCjkOrHangulWideSymbol(cp) || cp >= 0x10000) {
                score += 20.0;
            } else {
                score += 1.0;
            }
        }
        return score;
    }

    // Walk raw bytes in DBCS order in lockstep with decoded Unicode code points
    // so we can inspect both byte tiers (GB2312/Big5/KS X 1001) and decoded scripts.
    double score = 0.0;
    size_t hangulCount = 0;
    size_t hanjaCount = 0;
    size_t byteIdx = 0;
    size_t cpIdx = 0;

    while (byteIdx < raw.size()) {
        const uint8_t b0 = static_cast<uint8_t>(raw[byteIdx]);
        if (b0 < 0x80) {
            if (cpIdx >= cps.size() || cps[cpIdx] != b0) {
                return kInvalidScore;
            }
            byteIdx += 1;
            cpIdx += 1;
            continue;
        }

        if (byteIdx + 1 >= raw.size() || cpIdx >= cps.size()) {
            return kInvalidScore;
        }

        const uint8_t b1 = static_cast<uint8_t>(raw[byteIdx + 1]);
        const uint32_t cp = cps[cpIdx];

        if (enc == FilenameEncoding::CP949) {
            if (IsHangulSyllable(cp)) {
                hangulCount += 1;
                if (b0 >= 0xB0 && b0 <= 0xC8 && b1 >= 0xA1 && b1 <= 0xFE) {
                    score += ScoreHangulSyllable(cp);
                } else {
                    // UHC extended Hangul (rarely appears in game asset filenames)
                    score -= 4.0;
                }
            } else if (IsCjkIdeograph(cp)) {
                hanjaCount += 1;
                score += 1.0;
            } else {
                score -= 5.0;
            }
        } else if (enc == FilenameEncoding::CP936) {
            if (IsCjkIdeograph(cp)) {
                hanjaCount += 1;
                if (b0 >= 0xB0 && b0 <= 0xD7 && b1 >= 0xA1 && b1 <= 0xFE) {
                    score += 6.5; // GB2312 Level 1
                } else if (b0 >= 0xD8 && b0 <= 0xF7 && b1 >= 0xA1 && b1 <= 0xFE) {
                    score += 5.0; // GB2312 Level 2
                } else {
                    score += 1.0; // GBK/3-4 rare Hanzi
                }
            } else {
                score -= 5.0;
            }
        } else if (enc == FilenameEncoding::CP950) {
            if (IsCjkIdeograph(cp)) {
                hanjaCount += 1;
                const bool big5TrailLow = (b1 >= 0x40 && b1 <= 0x7E);
                const bool big5TrailHigh = (b1 >= 0xA1 && b1 <= 0xFE);
                if ((b0 >= 0xA4 && b0 <= 0xAF && (big5TrailLow || big5TrailHigh)) ||
                    (b0 >= 0xA4 && b0 <= 0xC6 && big5TrailLow)) {
                    score += 7.5; // Distinctive Big5 Level 1 range
                } else if (b0 >= 0xB0 && b0 <= 0xC6 && big5TrailHigh) {
                    score += 5.0; // Overlaps GB2312 Level 1
                } else if (b0 >= 0xC9 && b0 <= 0xF9 && (big5TrailLow || big5TrailHigh)) {
                    score += 4.0; // Big5 Level 2
                } else {
                    score += 1.0;
                }
            } else {
                score -= 5.0;
            }
        }

        byteIdx += 2;
        cpIdx += 1;
    }

    if (cpIdx != cps.size()) {
        return kInvalidScore;
    }

    if (enc == FilenameEncoding::CP949 && hangulCount > 0 && hanjaCount > 0) {
        score -= 10.0 * static_cast<double>(std::min(hangulCount, hanjaCount));
    }

    return score;
}

FilenameEncoding GetPreferredSystemTieBreaker() {
#if defined(_WIN32)
    switch (GetACP()) {
        case 949: return FilenameEncoding::CP949;
        case 936: return FilenameEncoding::CP936;
        case 950: return FilenameEncoding::CP950;
        default:  return FilenameEncoding::CP949;
    }
#else
    return FilenameEncoding::Utf8;
#endif
}

FilenameEncoding DetectSingleEntryEncoding(const std::string& raw) {
    constexpr std::array<FilenameEncoding, 4> candidates = {
        FilenameEncoding::Utf8,
        FilenameEncoding::CP949,
        FilenameEncoding::CP936,
        FilenameEncoding::CP950
    };

    FilenameEncoding best = GetPreferredSystemTieBreaker();
    double bestScore = -std::numeric_limits<double>::infinity();

    for (FilenameEncoding enc : candidates) {
        const double sc = ScoreRawEntry(raw, enc);
        if (sc > bestScore) {
            bestScore = sc;
            best = enc;
        }
    }

    if (bestScore <= kInvalidScore / 2.0) {
        return FilenameEncoding::SystemAcp;
    }
    return best;
}

bool TryCleanDecode(const std::string& raw, FilenameEncoding enc, std::string& outUtf8) {
    if (!DecodeToUtf8(raw, enc, outUtf8)) {
        return false;
    }
    std::vector<uint32_t> cps;
    if (!DecodeUtf8CodePoints(outUtf8, cps)) {
        return false;
    }
    return !ContainsPuaOrReplacement(cps);
}

bool CanEncodeAllPaths(const std::vector<std::string>& utf8Paths, FilenameEncoding enc) {
    std::string tmp;
    for (const auto& p : utf8Paths) {
        if (!EncodeFromUtf8(p, enc, tmp) || tmp.size() >= 256) {
            return false;
        }
    }
    return true;
}

} // namespace

bool TryParseFilenameEncoding(const std::string& name, FilenameEncoding& outEncoding) {
    const std::string lower = ToLowerAscii(name);
    if (lower == "auto") {
        outEncoding = FilenameEncoding::Auto;
        return true;
    }
    if (lower == "utf8" || lower == "utf-8" || lower == "65001") {
        outEncoding = FilenameEncoding::Utf8;
        return true;
    }
    if (lower == "cp949" || lower == "949" || lower == "kr" || lower == "korean" || lower == "euc-kr") {
        outEncoding = FilenameEncoding::CP949;
        return true;
    }
    if (lower == "cp936" || lower == "936" || lower == "gbk" || lower == "cn" || lower == "chinese") {
        outEncoding = FilenameEncoding::CP936;
        return true;
    }
    if (lower == "cp950" || lower == "950" || lower == "big5" || lower == "tw") {
        outEncoding = FilenameEncoding::CP950;
        return true;
    }
    if (lower == "acp" || lower == "system") {
        outEncoding = FilenameEncoding::SystemAcp;
        return true;
    }
    return false;
}

const char* FilenameEncodingName(FilenameEncoding enc) {
    switch (enc) {
        case FilenameEncoding::Auto:      return "Auto";
        case FilenameEncoding::Utf8:      return "UTF-8";
        case FilenameEncoding::CP949:     return "CP949 (Korean)";
        case FilenameEncoding::CP936:     return "CP936 (Simplified Chinese / GBK)";
        case FilenameEncoding::CP950:     return "CP950 (Traditional Chinese / Big5)";
        case FilenameEncoding::SystemAcp: return "System ACP";
    }
    return "Unknown";
}

std::string PathToUtf8(const fs::path& p) {
#if defined(_WIN32)
    std::string utf8;
    if (WideToMultiByteWin(p.wstring(), CP_UTF8, utf8)) {
        return utf8;
    }
    return p.string();
#else
    return p.string();
#endif
}

fs::path Utf8ToPath(const std::string& utf8) {
#if defined(_WIN32)
    std::wstring wide;
    if (MultiByteToWideWin(utf8, CP_UTF8, wide)) {
        return fs::path(wide);
    }
    // Fallback to ACP if input came from a non-UTF-8 source
    if (MultiByteToWideWin(utf8, CP_ACP, wide)) {
        return fs::path(wide);
    }
    return fs::path(utf8);
#else
    return fs::path(utf8);
#endif
}

bool IsPureAscii(const std::string& s) {
    for (unsigned char c : s) {
        if (c >= 0x80) {
            return false;
        }
    }
    return true;
}

bool IsValidUtf8(const std::string& s) {
    std::vector<uint32_t> cps;
    return DecodeUtf8CodePoints(s, cps);
}

bool HasUtf8CjkOrHangul(const std::string& utf8) {
    std::vector<uint32_t> cps;
    if (!DecodeUtf8CodePoints(utf8, cps)) {
        return false;
    }
    for (uint32_t cp : cps) {
        if (IsCjkOrHangulWideSymbol(cp) || cp >= 0x10000) {
            return true;
        }
    }
    return false;
}

bool DecodeToUtf8(const std::string& raw, FilenameEncoding enc, std::string& outUtf8) {
    if (raw.empty()) {
        outUtf8.clear();
        return true;
    }

    if (enc == FilenameEncoding::Utf8 || enc == FilenameEncoding::Auto) {
        if (IsValidUtf8(raw)) {
            outUtf8 = raw;
            return true;
        }
        return false;
    }

#if defined(_WIN32)
    std::wstring wide;
    if (!MultiByteToWideWin(raw, ToWin32CodePage(enc), wide)) {
        return false;
    }
    return WideToMultiByteWin(wide, CP_UTF8, outUtf8);
#else
    for (const char* charset : IconvCharsetCandidates(enc)) {
        if (RunIconv("UTF-8", charset, raw, outUtf8)) {
            return true;
        }
    }
    return false;
#endif
}

bool EncodeFromUtf8(const std::string& utf8, FilenameEncoding enc, std::string& outRaw) {
    if (utf8.empty()) {
        outRaw.clear();
        return true;
    }

    if (enc == FilenameEncoding::Utf8 || enc == FilenameEncoding::Auto) {
        if (!IsValidUtf8(utf8)) {
            return false;
        }
        outRaw = utf8;
        return true;
    }

#if defined(_WIN32)
    std::wstring wide;
    if (!MultiByteToWideWin(utf8, CP_UTF8, wide)) {
        return false;
    }
    return WideToMultiByteWin(wide, ToWin32CodePage(enc), outRaw);
#else
    for (const char* charset : IconvCharsetCandidates(enc)) {
        if (RunIconv(charset, "UTF-8", utf8, outRaw)) {
            return true;
        }
    }
    return false;
#endif
}

FilenameEncoding DetectArchiveFilenameEncoding(const std::vector<std::string>& rawFilenames) {
    constexpr std::array<FilenameEncoding, 4> candidates = {
        FilenameEncoding::Utf8,
        FilenameEncoding::CP949,
        FilenameEncoding::CP936,
        FilenameEncoding::CP950
    };

    std::array<double, 4> totals{};
    size_t nonAsciiCount = 0;

    for (const std::string& raw : rawFilenames) {
        if (IsPureAscii(raw)) {
            continue;
        }
        nonAsciiCount += 1;
        for (size_t i = 0; i < candidates.size(); ++i) {
            const double sc = ScoreRawEntry(raw, candidates[i]);
            totals[i] += std::max(sc, kArchiveEntryMinScore);
        }
    }

    if (nonAsciiCount == 0) {
        return FilenameEncoding::Utf8;
    }

    size_t bestIdx = 0;
    for (size_t i = 1; i < candidates.size(); ++i) {
        if (totals[i] > totals[bestIdx]) {
            bestIdx = i;
        }
    }

    // If the top candidate failed almost everywhere, fall back to SystemAcp
    if (totals[bestIdx] <= kArchiveEntryMinScore * static_cast<double>(nonAsciiCount) * 0.5) {
        return FilenameEncoding::SystemAcp;
    }

    return candidates[bestIdx];
}

std::string DecodePakFilename(
    const std::string& raw,
    FilenameEncoding archiveEnc,
    bool allowFallback
) {
    if (raw.empty() || IsPureAscii(raw)) {
        return raw;
    }

    std::string decoded;
    if (!allowFallback) {
        if (DecodeToUtf8(raw, archiveEnc, decoded)) {
            return decoded;
        }
        return raw;
    }

    // Handle stray UTF-8 CJK/Hangul entries inside an otherwise DBCS archive
    if (archiveEnc != FilenameEncoding::Utf8 && IsValidUtf8(raw) && HasUtf8CjkOrHangul(raw)) {
        const double utf8Score = ScoreRawEntry(raw, FilenameEncoding::Utf8);
        const double archScore = ScoreRawEntry(raw, archiveEnc);
        if (archScore <= kInvalidScore / 2.0 || utf8Score > archScore + 5.0) {
            return raw;
        }
    }

    if (archiveEnc != FilenameEncoding::Auto && TryCleanDecode(raw, archiveEnc, decoded)) {
        return decoded;
    }

    const FilenameEncoding entryEnc = DetectSingleEntryEncoding(raw);
    if (TryCleanDecode(raw, entryEnc, decoded)) {
        return decoded;
    }

    if (DecodeToUtf8(raw, FilenameEncoding::SystemAcp, decoded)) {
        return decoded;
    }

    return raw;
}

FilenameEncoding ChoosePackFilenameEncoding(
    const std::vector<std::string>& utf8RelPaths,
    FilenameEncoding requested
) {
    if (requested != FilenameEncoding::Auto) {
        return requested;
    }

    size_t hangulCount = 0;
    size_t hanziCount = 0;
    size_t otherNonAsciiCount = 0;

    for (const std::string& p : utf8RelPaths) {
        std::vector<uint32_t> cps;
        if (!DecodeUtf8CodePoints(p, cps)) {
            return FilenameEncoding::Utf8;
        }
        for (uint32_t cp : cps) {
            if (cp < 0x80) {
                continue;
            }
            if (IsHangulAny(cp)) {
                hangulCount += 1;
            } else if (IsCjkIdeograph(cp)) {
                hanziCount += 1;
            } else {
                otherNonAsciiCount += 1;
            }
        }
    }

    if (hangulCount == 0 && hanziCount == 0 && otherNonAsciiCount == 0) {
        return FilenameEncoding::Utf8;
    }

    if (hangulCount > 0 && hanziCount == 0 && CanEncodeAllPaths(utf8RelPaths, FilenameEncoding::CP949)) {
        return FilenameEncoding::CP949;
    }

    if (hanziCount > 0 && hangulCount == 0) {
#if defined(_WIN32)
        if (GetACP() == 950 && CanEncodeAllPaths(utf8RelPaths, FilenameEncoding::CP950)) {
            return FilenameEncoding::CP950;
        }
#endif
        if (CanEncodeAllPaths(utf8RelPaths, FilenameEncoding::CP936)) {
            return FilenameEncoding::CP936;
        }
        if (CanEncodeAllPaths(utf8RelPaths, FilenameEncoding::CP950)) {
            return FilenameEncoding::CP950;
        }
    }

    return FilenameEncoding::Utf8;
}

std::string EncodePakFilename(
    const std::string& utf8RelPath,
    FilenameEncoding enc,
    bool* outUsedFallback
) {
    if (outUsedFallback) {
        *outUsedFallback = false;
    }
    if (utf8RelPath.empty() || IsPureAscii(utf8RelPath) ||
        enc == FilenameEncoding::Utf8 || enc == FilenameEncoding::Auto) {
        return utf8RelPath;
    }

    std::string encoded;
    if (EncodeFromUtf8(utf8RelPath, enc, encoded)) {
        return encoded;
    }

    if (outUsedFallback) {
        *outUsedFallback = true;
    }
    return utf8RelPath;
}

void InitConsoleUtf8() {
#if defined(_WIN32)
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
#endif
}

std::vector<std::string> GetCommandLineArgsUtf8(int argc, char* argv[]) {
#if defined(_WIN32)
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv && wargc > 0) {
        std::vector<std::string> args;
        args.reserve(static_cast<size_t>(wargc));
        for (int i = 0; i < wargc; ++i) {
            std::string utf8;
            if (WideToMultiByteWin(wargv[i], CP_UTF8, utf8)) {
                args.push_back(std::move(utf8));
            } else {
                args.emplace_back();
            }
        }
        LocalFree(wargv);
        return args;
    }
#endif
    std::vector<std::string> args;
    args.reserve(static_cast<size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        args.emplace_back(argv[i] ? argv[i] : "");
    }
    return args;
}

void PrintOut(const std::string& utf8) {
#if defined(_WIN32)
    WriteStreamWin(STD_OUTPUT_HANDLE, std::cout, utf8);
#else
    std::cout.write(utf8.data(), static_cast<std::streamsize>(utf8.size()));
#endif
}

void PrintErr(const std::string& utf8) {
#if defined(_WIN32)
    WriteStreamWin(STD_ERROR_HANDLE, std::cerr, utf8);
#else
    std::cerr.write(utf8.data(), static_cast<std::streamsize>(utf8.size()));
#endif
}

bool ReadConsoleLineUtf8(std::string& outUtf8) {
    outUtf8.clear();
#if defined(_WIN32)
    std::cout.flush();
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (hIn != INVALID_HANDLE_VALUE && hIn != nullptr && GetConsoleMode(hIn, &mode)) {
        std::wstring line;
        wchar_t ch = 0;
        DWORD charsRead = 0;
        bool readAny = false;
        while (true) {
            charsRead = 0;
            if (!ReadConsoleW(hIn, &ch, 1, &charsRead, nullptr) || charsRead == 0) {
                break;
            }
            readAny = true;
            if (ch == L'\r') {
                continue;
            }
            if (ch == L'\n') {
                break;
            }
            line.push_back(ch);
        }
        if (!readAny && line.empty()) {
            return false;
        }
        return WideToMultiByteWin(line, CP_UTF8, outUtf8);
    }
#endif
    if (!std::getline(std::cin, outUtf8)) {
        return false;
    }
    if (!outUtf8.empty() && outUtf8.back() == '\r') {
        outUtf8.pop_back();
    }
    return true;
}

} // namespace DragonNest
