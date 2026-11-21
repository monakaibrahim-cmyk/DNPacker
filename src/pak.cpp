#include "pak.h"
#include "crypto.h"
#include "miniz.h"

#include <iostream>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <algorithm>
#include <cstring>
#include <memory>

namespace fs = std::filesystem;

namespace DragonNest {

// Cross-platform 64-bit file helpers
#if defined(_WIN32)
static FILE* PortableFileOpen(const fs::path& p, const char* mode) {
    std::wstring wmode(mode, mode + std::strlen(mode));
    return _wfopen(p.c_str(), wmode.c_str());
}
static int PortableFileSeek64(FILE* f, int64_t offset, int origin) {
    return _fseeki64(f, offset, origin);
}
static int64_t PortableFileTell64(FILE* f) {
    return _ftelli64(f);
}
#else
static FILE* PortableFileOpen(const fs::path& p, const char* mode) {
    return fopen(p.c_str(), mode);
}
static int PortableFileSeek64(FILE* f, int64_t offset, int origin) {
    return fseeko(f, offset, origin);
}
static int64_t PortableFileTell64(FILE* f) {
    return ftello(f);
}
#endif

static inline void SafeStrCopy(char* dest, size_t destSize, const char* src) {
    if (!dest || destSize == 0) return;
    std::strncpy(dest, src ? src : "", destSize - 1);
    dest[destSize - 1] = '\0';
}

PakArchive::~PakArchive() {
    Close();
}

void PakArchive::Close() {
    if (m_pFile) {
        std::fclose(m_pFile);
        m_pFile = nullptr;
    }
    m_entries.clear();
    m_detectedEncoding = FilenameEncoding::Auto;
}

bool PakArchive::ReadBytes(uint64_t offset, void* buffer, size_t size) const {
    if (!m_pFile) return false;
    if (PortableFileSeek64(m_pFile, static_cast<int64_t>(offset), SEEK_SET) != 0) {
        return false;
    }
    return std::fread(buffer, 1, size, m_pFile) == size;
}

bool PakArchive::Open(const fs::path& pakPath, FilenameEncoding encoding) {
    Close();
    m_path = pakPath;

    m_pFile = PortableFileOpen(pakPath, "rb");
    if (!m_pFile) {
        return false;
    }

    // 1. Read archive header (272 bytes)
    if (!ReadBytes(0, &m_header, sizeof(m_header))) {
        Close();
        return false;
    }

    // Validate magic prefix ("EyedentityGames Packing File")
    // Supports both "EyedentityGames Packing File 0.1" (v10 / old archives) and "EyedentityGames Packing File 01" (v11)
    if (std::strncmp(m_header.magic, PAK_MAGIC_PREFIX, std::strlen(PAK_MAGIC_PREFIX)) != 0) {
        Close();
        return false;
    }

    // Validate version (Version 10, 11, and legacy versions supported)
    if (m_header.version > 100) {
        Close();
        return false;
    }

    if (m_header.fileCount == 0) {
        return true; // Empty archive is technically valid
    }

    // Determine File Entry Table Offset:
    // In v11: m_header.tableOffset is stored explicitly.
    // In v10 / old archives: table is located at the end of the file if tableOffset == 0.
    uint64_t tableOffset = m_header.tableOffset;
    if (tableOffset == 0 || m_header.version < 11) {
        PortableFileSeek64(m_pFile, 0, SEEK_END);
        int64_t fileSize = PortableFileTell64(m_pFile);
        uint64_t expectedOffset = static_cast<uint64_t>(fileSize) - (static_cast<uint64_t>(m_header.fileCount) * sizeof(PakEntryRaw));
        if (tableOffset == 0 || tableOffset > static_cast<uint64_t>(fileSize)) {
            tableOffset = expectedOffset;
        }
    }

    // 2. Read File Entry Table (316 bytes per entry)
    std::vector<PakEntryRaw> rawEntries(m_header.fileCount);
    size_t tableSize = static_cast<size_t>(m_header.fileCount) * sizeof(PakEntryRaw);

    if (!ReadBytes(tableOffset, rawEntries.data(), tableSize)) {
        Close();
        return false;
    }

    // Extract raw null-terminated entry names and determine archive filename encoding
    std::vector<std::string> rawNames;
    rawNames.reserve(rawEntries.size());
    for (const auto& raw : rawEntries) {
        const size_t nameLen = strnlen(raw.filename, sizeof(raw.filename));
        rawNames.emplace_back(raw.filename, nameLen);
    }

    const bool autoDetect = (encoding == FilenameEncoding::Auto);
    m_detectedEncoding = autoDetect ? DetectArchiveFilenameEncoding(rawNames) : encoding;

    // 3. Populate high-level entries
    m_entries.reserve(m_header.fileCount);

    uint8_t headerKeyBytes[32];
    GetAES256Key(HEADER_KEY_STR, headerKeyBytes);
    AES256ECB headerCipher(headerKeyBytes);

    for (size_t i = 0; i < rawEntries.size(); ++i) {
        const auto& raw = rawEntries[i];
        PakEntry entry;
        entry.filename = DecodePakFilename(rawNames[i], m_detectedEncoding, autoDetect);
        entry.compressedSize = raw.compressedSize;
        entry.uncompressedSize = raw.uncompressedSize;
        entry.offset = raw.offset;

        // Check if file is encrypted (first 16 bytes contain EwAF256 after decrypt)
        if (entry.compressedSize >= 16) {
            uint8_t first16[16];
            if (ReadBytes(entry.offset, first16, 16)) {
                uint8_t decHeader[16];
                if (headerCipher.DecryptBlock(first16, decHeader)) {
                    if (std::memcmp(decHeader, ENCRYPTION_MAGIC, 7) == 0) {
                        entry.isEncrypted = true;
                        std::string hexId(reinterpret_cast<char*>(decHeader + 7), 8);
                        try {
                            entry.keyId = static_cast<uint32_t>(std::stoul(hexId, nullptr, 16));
                        } catch (...) {
                            entry.keyId = DEFAULT_DATA_KEY_ID;
                        }
                    }
                }
            }
        }

        m_entries.push_back(std::move(entry));
    }

    return true;
}

bool PakArchive::ExtractFile(const PakEntry& entry, std::vector<uint8_t>& outData) {
    if (entry.compressedSize == 0) {
        outData.clear();
        return true;
    }

    std::vector<uint8_t> rawPayload(entry.compressedSize);
    if (!ReadBytes(entry.offset, rawPayload.data(), entry.compressedSize)) {
        return false;
    }

    uint8_t headerKeyBytes[32];
    GetAES256Key(HEADER_KEY_STR, headerKeyBytes);
    AES256ECB headerCipher(headerKeyBytes);

    const uint8_t* compressedStream = rawPayload.data();
    size_t compressedLen = rawPayload.size();
    std::vector<uint8_t> decryptedBody;

    // Check EwAF256 encryption only if file entry is marked encrypted
    if (entry.isEncrypted && rawPayload.size() >= 16) {
        uint8_t decHeader[16];
        if (headerCipher.DecryptBlock(rawPayload.data(), decHeader)) {
            if (std::memcmp(decHeader, ENCRYPTION_MAGIC, 7) == 0) {
                std::string hexId(reinterpret_cast<char*>(decHeader + 7), 8);
                uint32_t keyId = DEFAULT_DATA_KEY_ID;
                try {
                    keyId = static_cast<uint32_t>(std::stoul(hexId, nullptr, 16));
                } catch (...) {}

                std::string keyStr;
                if (!HasKey(keyId)) {
                    static bool s_warned = false;
                    if (!s_warned) {
                        std::cerr << "[!] Warning: File encrypted with unknown Key ID: 0x"
                                  << std::hex << std::uppercase << keyId << std::dec << "\n"
                                  << "    If the game was recently updated, drag dragonnest_x64.exe onto dnpak\n"
                                  << "    to extract the newest keys automatically into keys.txt!\n";
                        s_warned = true;
                    }
                    keyStr = DEFAULT_DATA_KEY_STR;
                } else {
                    keyStr = GetKeyString(keyId);
                }

                uint8_t dataKeyBytes[32];
                GetAES256Key(keyStr, dataKeyBytes);

                AES256ECB dataCipher(dataKeyBytes);
                const uint8_t* encBodyPtr = rawPayload.data() + 16;
                size_t encBodyLen = rawPayload.size() - 16;

                if (encBodyLen % 16 == 0 && encBodyLen > 0) {
                    decryptedBody = dataCipher.Decrypt(encBodyPtr, encBodyLen);
                    AES256ECB::RemovePKCS7Padding(decryptedBody);
                    compressedStream = decryptedBody.data();
                    compressedLen = decryptedBody.size();
                }
            }
        }
    }

    // Decompress via zlib (miniz)
    outData.resize(entry.uncompressedSize > 0 ? entry.uncompressedSize : compressedLen);
    mz_ulong destLen = static_cast<mz_ulong>(outData.size());
    int status = mz_uncompress(
        outData.data(),
        &destLen,
        compressedStream,
        static_cast<mz_ulong>(compressedLen)
    );

    if (status == MZ_OK) {
        outData.resize(destLen);
        return true;
    } else {
        // If not compressed, return stream directly
        outData.assign(compressedStream, compressedStream + compressedLen);
        return true;
    }
}

static bool MatchesFilter(const std::string& name, const std::string& filter) {
    if (filter.empty()) return true;

    // Simple wildcard support: *.ext or pattern*
    if (filter.front() == '*' && filter.size() > 1) {
        std::string suffix = filter.substr(1);
        if (name.size() >= suffix.size()) {
            return name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0;
        }
        return false;
    }
    return name.find(filter) != std::string::npos;
}

bool PakArchive::UnpackAll(const fs::path& outputDir, const std::string& filter) {
    fs::create_directories(outputDir);

    size_t count = 0;
    size_t total = m_entries.size();

    for (size_t i = 0; i < total; ++i) {
        const auto& entry = m_entries[i];
        if (!MatchesFilter(entry.filename, filter)) {
            continue;
        }

        std::vector<uint8_t> data;
        if (!ExtractFile(entry, data)) {
            PrintErr("[-] Error extracting: " + entry.filename + "\n");
            continue;
        }

        // Sanitize UTF-8 path:
        // 1. Strip drive letter if present (e.g. C:)
        // 2. Strip leading slashes/backslashes so std::filesystem does not resolve to drive root
        // 3. Prevent directory traversal attacks (.. and .)
        std::string cleanName = entry.filename;
        if (cleanName.size() >= 2 && cleanName[1] == ':' &&
            ((cleanName[0] >= 'A' && cleanName[0] <= 'Z') || (cleanName[0] >= 'a' && cleanName[0] <= 'z'))) {
            cleanName = cleanName.substr(2);
        }

        size_t startPos = 0;
        while (startPos < cleanName.size() && (cleanName[startPos] == '/' || cleanName[startPos] == '\\')) {
            startPos++;
        }
        cleanName = cleanName.substr(startPos);

        // Safe in UTF-8 because 0x5C ('\\') never appears in multi-byte sequences
        for (char& c : cleanName) {
            if (c == '\\') c = '/';
        }

        fs::path relPath = Utf8ToPath(cleanName);
        fs::path sanitizedRelPath;
        for (const auto& part : relPath) {
            if (part.empty() || part == ".." || part == "." || part == "/" || part == "\\") {
                continue;
            }
            sanitizedRelPath /= part;
        }

        if (sanitizedRelPath.empty()) {
            PrintErr("[-] Skipping invalid entry filename: " + entry.filename + "\n");
            continue;
        }

        fs::path outFilePath = outputDir / sanitizedRelPath;
        if (!outFilePath.parent_path().empty()) {
            fs::create_directories(outFilePath.parent_path());
        }

        FILE* outFile = PortableFileOpen(outFilePath, "wb");
        if (outFile) {
            bool writeOk = data.empty() || (std::fwrite(data.data(), 1, data.size(), outFile) == data.size());
            std::fclose(outFile);
            if (!writeOk) {
                PrintErr("[-] Failed to write complete data: " + PathToUtf8(outFilePath) + "\n");
                continue;
            }
            count++;

            std::stringstream ss;
            ss << "[" << (i + 1) << "/" << total << "] Extracted: " << entry.filename;
            if (entry.isEncrypted) {
                ss << " [Enc: 0x" << std::hex << std::uppercase << entry.keyId << std::dec << "]";
            } else {
                ss << " [Unencrypted]";
            }
            ss << " (" << data.size() << " bytes)\n";
            PrintOut(ss.str());
        } else {
            PrintErr("[-] Failed to write: " + PathToUtf8(outFilePath) + "\n");
        }
    }

    PrintOut("\nUnpacking complete! Extracted " + std::to_string(count) + " files.\n");
    return true;
}

void PakArchive::PrintInfo() const {
    std::stringstream ss;
    ss << "Archive:      " << PathToUtf8(m_path) << "\n";
    ss << "Version:      " << m_header.version << "\n";
    ss << "File Count:   " << m_header.fileCount << "\n";
    ss << "Table Offset: 0x" << std::hex << std::uppercase << m_header.tableOffset
       << std::dec << " (" << m_header.tableOffset << " bytes)\n";
    if (m_detectedEncoding != FilenameEncoding::Auto) {
        ss << "Filename Enc: " << FilenameEncodingName(m_detectedEncoding) << "\n";
    }
    PrintOut(ss.str());
}

void PakArchive::List(const std::string& filter) const {
    PrintInfo();
    std::stringstream header;
    header << "Offset      Comp Size     Orig Size     Status          Filename\n"
           << "--------------------------------------------------------------------------------\n";
    PrintOut(header.str());

    for (const auto& e : m_entries) {
        if (!MatchesFilter(e.filename, filter)) continue;

        std::string status = "Plain";
        if (e.isEncrypted) {
            std::stringstream ss;
            ss << "Enc(0x" << std::hex << e.keyId << ")";
            status = ss.str();
        }

        std::stringstream row;
        row << "0x" << std::hex << std::right << std::setw(8) << std::setfill('0') << e.offset << std::dec << "  "
            << std::left << std::setw(14) << std::setfill(' ') << e.compressedSize
            << std::setw(14) << e.uncompressedSize
            << std::setw(16) << status
            << e.filename << "\n";
        PrintOut(row.str());
    }
}

bool PakArchive::Pack(
    const fs::path& sourceDir,
    const fs::path& pakPath,
    bool encrypt,
    uint32_t keyId,
    bool oldFormat,
    FilenameEncoding encoding
) {
    if (!fs::exists(sourceDir) || !fs::is_directory(sourceDir)) {
        PrintErr("[-] Source directory does not exist: " + PathToUtf8(sourceDir) + "\n");
        return false;
    }

    std::vector<fs::path> filePaths;
    std::vector<std::string> utf8RelNames;
    bool hasNonAsciiNames = false;

    for (const auto& entry : fs::recursive_directory_iterator(sourceDir)) {
        if (entry.is_regular_file()) {
            filePaths.push_back(entry.path());
            std::string relUtf8 = PathToUtf8(fs::relative(entry.path(), sourceDir));
            // Convert to Windows backslashes as expected by Dragon Nest engine
            for (char& c : relUtf8) {
                if (c == '/') c = '\\';
            }
            if (!IsPureAscii(relUtf8)) {
                hasNonAsciiNames = true;
            }
            utf8RelNames.push_back(std::move(relUtf8));
        }
    }

    FilenameEncoding targetEncoding = ChoosePackFilenameEncoding(utf8RelNames, encoding);

    {
        std::stringstream ss;
        ss << "Packing " << filePaths.size() << " files into '" << PathToUtf8(pakPath) << "'...\n";
        if (!encrypt || oldFormat) {
            ss << "[i] Packing Mode: Old / Unencrypted (Version " << (oldFormat ? "10" : "11") << ", Standard Deflate)\n";
        } else {
            ss << "[i] Packing Mode: Modern Encrypted (Version 11, AES-256 Key ID: 0x"
               << std::hex << std::uppercase << keyId << std::dec << ")\n";
        }
        if (hasNonAsciiNames || encoding != FilenameEncoding::Auto) {
            ss << "[i] Filename Encoding: " << FilenameEncodingName(targetEncoding) << "\n";
        }
        PrintOut(ss.str());
    }

    FILE* pOut = PortableFileOpen(pakPath, "wb");
    if (!pOut) {
        PrintErr("[-] Failed to create output file: " + PathToUtf8(pakPath) + "\n");
        return false;
    }

    // Reserve 272 bytes for header
    uint8_t zeroHeader[sizeof(PakHeaderRaw)]{};
    std::fwrite(zeroHeader, 1, sizeof(zeroHeader), pOut);

    // Initialize encryption ciphers if enabled
    uint8_t headerKeyBytes[32]{};
    uint8_t dataKeyBytes[32]{};
    std::unique_ptr<AES256ECB> headerCipher;
    std::unique_ptr<AES256ECB> dataCipher;

    if (encrypt && !oldFormat) {
        GetAES256Key(HEADER_KEY_STR, headerKeyBytes);
        headerCipher = std::make_unique<AES256ECB>(headerKeyBytes);

        std::string dataKeyStr = GetKeyString(keyId);
        GetAES256Key(dataKeyStr, dataKeyBytes);
        dataCipher = std::make_unique<AES256ECB>(dataKeyBytes);
    }

    std::vector<PakEntryRaw> rawTable;
    rawTable.reserve(filePaths.size());

    // 1. Write file payloads
    for (size_t i = 0; i < filePaths.size(); ++i) {
        const fs::path& filePath = filePaths[i];
        const std::string& relUtf8 = utf8RelNames[i];

        bool usedFallback = false;
        std::string encodedRelName = EncodePakFilename(relUtf8, targetEncoding, &usedFallback);
        if (usedFallback) {
            PrintErr("[-] Warning: Entry cannot be represented in " +
                     std::string(FilenameEncodingName(targetEncoding)) +
                     ", falling back to UTF-8: " + relUtf8 + "\n");
        }

        if (encodedRelName.size() >= sizeof(PakEntryRaw::filename)) {
            PrintErr("[-] Warning: Path exceeds 255-byte PAK limit (" +
                     std::to_string(encodedRelName.size()) + " bytes), skipping: " + relUtf8 + "\n");
            continue;
        }

        FILE* inFile = PortableFileOpen(filePath, "rb");
        if (!inFile) {
            PrintErr("[-] Warning: Failed to open " + PathToUtf8(filePath) + ", skipping.\n");
            continue;
        }

        PortableFileSeek64(inFile, 0, SEEK_END);
        int64_t uncompSize64 = PortableFileTell64(inFile);
        if (uncompSize64 < 0) {
            std::fclose(inFile);
            PrintErr("[-] Warning: Failed to determine size of " + PathToUtf8(filePath) + ", skipping.\n");
            continue;
        }
        PortableFileSeek64(inFile, 0, SEEK_SET);

        size_t uncompSize = static_cast<size_t>(uncompSize64);
        std::vector<uint8_t> plainData(uncompSize);
        if (uncompSize > 0 && std::fread(plainData.data(), 1, uncompSize, inFile) != uncompSize) {
            std::fclose(inFile);
            PrintErr("[-] Warning: Failed to read " + PathToUtf8(filePath) + ", skipping.\n");
            continue;
        }
        std::fclose(inFile);

        // Compress with zlib
        mz_ulong compBound = mz_compressBound(static_cast<mz_ulong>(uncompSize));
        std::vector<uint8_t> compBuffer(compBound);
        mz_ulong actualCompLen = compBound;
        const unsigned char emptyByte = 0;
        const unsigned char* srcPtr = plainData.empty() ? &emptyByte : plainData.data();

        mz_compress(
            compBuffer.data(),
            &actualCompLen,
            srcPtr,
            static_cast<mz_ulong>(uncompSize)
        );

        compBuffer.resize(actualCompLen);

        int64_t curPos = PortableFileTell64(pOut);
        uint32_t fileOffset = static_cast<uint32_t>(curPos);

        std::vector<uint8_t> finalPayload;
        if (encrypt && !oldFormat && headerCipher && dataCipher) {
            // Build 16-byte header: EwAF256 + 8 hex chars + \0
            uint8_t headerPlain[16]{};
            std::memcpy(headerPlain, ENCRYPTION_MAGIC, 7);
            char hexBuf[9];
            std::snprintf(hexBuf, sizeof(hexBuf), "%08X", keyId);
            std::memcpy(headerPlain + 7, hexBuf, 8);
            headerPlain[15] = 0;

            uint8_t encHdr[16];
            headerCipher->EncryptBlock(headerPlain, encHdr);

            // Pad compressed data with PKCS#7 to 16-byte boundary
            std::vector<uint8_t> paddedData = AES256ECB::AddPKCS7Padding(compBuffer.data(), compBuffer.size());
            std::vector<uint8_t> encBody = dataCipher->Encrypt(paddedData.data(), paddedData.size());

            finalPayload.resize(16 + encBody.size());
            std::memcpy(finalPayload.data(), encHdr, 16);
            std::memcpy(finalPayload.data() + 16, encBody.data(), encBody.size());
        } else {
            // Old / Unencrypted format: directly write standard zlib compressed stream
            finalPayload = std::move(compBuffer);
        }

        std::fwrite(finalPayload.data(), 1, finalPayload.size(), pOut);

        PakEntryRaw rawEntry{};
        std::memcpy(rawEntry.filename, encodedRelName.data(), encodedRelName.size());
        rawEntry.filename[encodedRelName.size()] = '\0';
        rawEntry.compressedSize = static_cast<uint32_t>(finalPayload.size());
        rawEntry.uncompressedSize = static_cast<uint32_t>(uncompSize);
        rawEntry.reserved = rawEntry.compressedSize;
        rawEntry.offset = fileOffset;

        rawTable.push_back(rawEntry);
    }

    // 2. Write File Entry Table at end of file
    int64_t tablePos = PortableFileTell64(pOut);
    uint32_t tableOffset = static_cast<uint32_t>(tablePos);

    std::fwrite(rawTable.data(), sizeof(PakEntryRaw), rawTable.size(), pOut);

    // 3. Write Archive Header at offset 0
    PortableFileSeek64(pOut, 0, SEEK_SET);

    PakHeaderRaw finalHdr{};
    // For oldFormat use classic "EyedentityGames Packing File 0.1", for modern use "EyedentityGames Packing File 01"
    const char* magicStr = oldFormat ? PAK_MAGIC_V10 : PAK_MAGIC;
    SafeStrCopy(finalHdr.magic, sizeof(finalHdr.magic), magicStr);
    finalHdr.version = oldFormat ? 10 : 11;
    finalHdr.fileCount = static_cast<uint32_t>(rawTable.size());
    finalHdr.tableOffset = tableOffset;

    std::fwrite(&finalHdr, 1, sizeof(finalHdr), pOut);
    std::fclose(pOut);

    PrintOut("[+] Packing completed successfully! Output: " + PathToUtf8(pakPath) + "\n");
    return true;
}

} // namespace DragonNest
