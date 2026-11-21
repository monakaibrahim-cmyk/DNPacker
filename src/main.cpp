#include "pak.h"
#include "key_table.h"
#include "key_extractor.h"
#include "encoding.h"

#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <filesystem>
#include <algorithm>
#include <cctype>

#if defined(_WIN32)
#include <windows.h>
#pragma comment(lib, "user32.lib")
#endif

namespace fs = std::filesystem;

namespace {

fs::path GetExeDirectory(const std::string& arg0Utf8) {
#if defined(_WIN32)
    std::vector<wchar_t> buf(1024);
    while (buf.size() <= 32768) {
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len > 0 && len < buf.size()) {
            return fs::path(std::wstring(buf.data(), len)).parent_path();
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            break;
        }
        buf.resize(buf.size() * 2);
    }
#endif
    try {
        if (!arg0Utf8.empty()) {
            fs::path p = DragonNest::Utf8ToPath(arg0Utf8);
            if (p.is_absolute()) {
                return p.parent_path();
            }
            return (fs::current_path() / p).parent_path();
        }
    } catch (...) {}
    return fs::current_path();
}

bool IsLaunchedFromExplorer() {
#if defined(_WIN32)
    HWND consoleWnd = GetConsoleWindow();
    if (!consoleWnd) return false;
    DWORD pid = 0;
    GetWindowThreadProcessId(consoleWnd, &pid);
    return (GetCurrentProcessId() == pid);
#else
    return false;
#endif
}

void WaitIfExplorer() {
    if (IsLaunchedFromExplorer()) {
        DragonNest::PrintOut("\nPress Enter to exit...");
        std::string dummy;
        DragonNest::ReadConsoleLineUtf8(dummy);
    }
}

std::string ToLower(std::string str) {
    std::transform(str.begin(), str.end(), str.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return str;
}

std::string TrimWhitespace(std::string s) {
    auto isSpace = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && isSpace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && isSpace(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}

fs::path MakeDefaultPakPath(const fs::path& inDir) {
    fs::path cleanDir = inDir.lexically_normal();
    while (!cleanDir.has_filename() && cleanDir.has_parent_path() && cleanDir != cleanDir.root_path()) {
        cleanDir = cleanDir.parent_path();
    }
    if (cleanDir.empty() || cleanDir == "." || cleanDir.filename() == ".") {
        cleanDir = fs::current_path();
    }
    fs::path outPak = cleanDir;
    outPak += ".pak";
    return outPak;
}

bool ParseEncodingFlag(
    const std::vector<std::string>& args,
    size_t& idx,
    DragonNest::FilenameEncoding& outEncoding
) {
    const std::string& arg = args[idx];
    std::string val;
    if (arg == "--encoding") {
        if (idx + 1 >= args.size()) {
            DragonNest::PrintErr("[-] Error: Missing value for --encoding\n");
            return false;
        }
        val = args[++idx];
    } else if (arg.rfind("--encoding=", 0) == 0) {
        val = arg.substr(11);
    } else {
        return false;
    }

    if (!DragonNest::TryParseFilenameEncoding(val, outEncoding)) {
        DragonNest::PrintErr("[-] Error: Unknown encoding '" + val + "'. Valid options: auto, utf8, cp949, cp936, cp950\n");
        return false;
    }
    return true;
}

void PrintBanner() {
    DragonNest::PrintOut(
        "===================================================================\n"
        "  DNPacker - Dragon Nest PAK Archive Tool (Cross-Platform C++)\n"
        "  High-Performance AES-256-ECB & zlib Deflate Compression\n"
        "===================================================================\n\n"
    );
}

void PrintKeyStatus(bool hasKeysTxt, const fs::path& keysPath) {
    if (hasKeysTxt) {
        DragonNest::PrintOut(
            "[i] Keys Status: Loaded custom keys from " + DragonNest::PathToUtf8(keysPath.filename()) +
            " (" + std::to_string(DragonNest::g_ActiveKeyTable.size()) + " keys active)\n\n"
        );
    } else {
        DragonNest::PrintOut(
            "[i] Keys Status: Using " + std::to_string(DragonNest::DEFAULT_KEYS.size()) + " built-in archive keys.\n"
            "    NOTE: If Dragon Nest received a new patch with new keys, simply drag\n"
            "          dragonnest_x64.exe onto dnpak to generate keys.txt automatically!\n\n"
        );
    }
}

void PrintUsage() {
    DragonNest::PrintOut(
        "Usage:\n"
        "  dnpacker unpack <archive.pak> [output_dir] [--filter <pattern>] [--encoding <enc>]\n"
        "  dnpacker unpack <client_folder> [output_dir] [--filter <pattern>] [--encoding <enc>]\n"
        "  dnpacker unpack <archive1.pak> <archive2.pak> ...\n"
        "  dnpacker pack <folder> [output.pak] [--old] [--no-encrypt] [--key <hex_key_id>] [--encoding <enc>]\n"
        "  dnpacker list <archive.pak> [--filter <pattern>] [--encoding <enc>]\n"
        "  dnpacker info <archive.pak> [--encoding <enc>]\n"
        "  dnpacker extract-keys <dragonnest_x64.exe> [output_keys.txt]\n\n"
        "Filename Encodings (--encoding):\n"
        "  auto (default), utf8, cp949 (Korean), cp936 (Simplified Chinese), cp950 (Traditional Chinese)\n\n"
        "Batch Unpacking:\n"
        "  - Drag client folder onto dnpacker       -> Merges all .pak files into 'GameRes'\n"
        "  - Pass client folder on CLI               -> dnpacker unpack <client_folder> [GameRes]\n"
        "  - Auto-detects and unpacks both Old (Version 10) & Modern (Version 11)\n"
        "  - Respects Dragon Nest load order (Resources first, Patches overwrite)\n\n"
        "Drag & Drop:\n"
        "  - Drag client folder onto dnpacker       -> Batch unpacks merged into 'GameRes'\n"
        "  - Drag multiple .pak files onto dnpacker -> Batch unpacks each archive to its own folder\n"
        "  - Drag asset folder onto dnpacker        -> Packs to .pak (prompts Modern vs Old format)\n"
        "  - Drag .exe onto dnpacker                -> Extracts encryption keys to keys.txt\n\n"
    );
}

bool HandleExtractKeys(const fs::path& exePath, fs::path outTxtPath, const fs::path& exeDir) {
    DragonNest::PrintOut("[*] Scanning executable for encryption keys: " + DragonNest::PathToUtf8(exePath) + "\n");
    std::map<uint32_t, std::string> extractedKeys;
    std::string errMsg;

    if (!DragonNest::ExtractKeysFromExecutable(exePath, extractedKeys, errMsg)) {
        DragonNest::PrintErr("[-] Extraction failed: " + errMsg + "\n");
        return false;
    }

    std::stringstream ss;
    ss << "[+] Successfully extracted " << extractedKeys.size() << " archive encryption keys!\n";
    ss << "-------------------------------------------------------------------\n";
    for (const auto& [id, str] : extractedKeys) {
        ss << "  Key ID: 0x" << std::hex << std::uppercase << id
           << " -> \"" << str << "\"\n";
        DragonNest::g_ActiveKeyTable[id] = str;
    }
    ss << std::dec << "-------------------------------------------------------------------\n";
    DragonNest::PrintOut(ss.str());

    if (outTxtPath.empty()) {
        outTxtPath = exeDir / "keys.txt";
    }

    if (DragonNest::SaveKeysToFile(outTxtPath, extractedKeys)) {
        DragonNest::PrintOut(
            "[+] Saved " + std::to_string(extractedKeys.size()) + " keys to: " + DragonNest::PathToUtf8(outTxtPath) + "\n"
            "[+] Future unpack / pack operations will automatically use these keys.\n"
        );
    }

    return true;
}

bool HandleUnpack(
    const fs::path& pakPath,
    fs::path outDir,
    const std::string& filter = "",
    DragonNest::FilenameEncoding encoding = DragonNest::FilenameEncoding::Auto
) {
    if (outDir.empty()) {
        outDir = pakPath.parent_path() / pakPath.stem();
    }

    DragonNest::PakArchive pak;
    if (!pak.Open(pakPath, encoding)) {
        DragonNest::PrintErr("[-] Error: Failed to open PAK archive: " + DragonNest::PathToUtf8(pakPath) + "\n");
        return false;
    }

    DragonNest::PrintOut(
        "[*] Unpacking " + DragonNest::PathToUtf8(pakPath) +
        " -> " + DragonNest::PathToUtf8(outDir) +
        " [Encoding: " + DragonNest::FilenameEncodingName(pak.GetDetectedEncoding()) + "]\n"
    );
    return pak.UnpackAll(outDir, filter);
}

bool HandleUnpackFolder(
    const fs::path& folderPath,
    fs::path baseOutDir = "",
    const std::string& filter = "",
    bool mergeIntoGameRes = true,
    DragonNest::FilenameEncoding encoding = DragonNest::FilenameEncoding::Auto
) {
    std::vector<fs::path> pakFiles;
    try {
        for (const auto& entry : fs::directory_iterator(folderPath)) {
            if (entry.is_regular_file() && ToLower(DragonNest::PathToUtf8(entry.path().extension())) == ".pak") {
                pakFiles.push_back(entry.path());
            }
        }
    } catch (const std::exception& ex) {
        DragonNest::PrintErr("[-] Error reading folder " + DragonNest::PathToUtf8(folderPath) + ": " + ex.what() + "\n");
        return false;
    }

    if (pakFiles.empty()) {
        DragonNest::PrintErr("[-] No .pak files found in directory: " + DragonNest::PathToUtf8(folderPath) + "\n");
        return false;
    }

    if (baseOutDir.empty()) {
        baseOutDir = mergeIntoGameRes ? (folderPath / "GameRes") : (folderPath / "Unpacked");
    }

    // Sort archives in Dragon Nest client load order:
    // 1. Resource*.pak (Base assets)
    // 2. Patch*.pak (Patches that overwrite base assets)
    // 3. Other / Mods
    auto GetPriority = [](const std::string& name) -> int {
        std::string lower = ToLower(name);
        if (lower.rfind("resource", 0) == 0) return 1;
        if (lower.rfind("patch", 0) == 0) return 2;
        return 3;
    };

    std::sort(pakFiles.begin(), pakFiles.end(), [&](const fs::path& a, const fs::path& b) {
        const std::string nameA = DragonNest::PathToUtf8(a.filename());
        const std::string nameB = DragonNest::PathToUtf8(b.filename());
        int pa = GetPriority(nameA);
        int pb = GetPriority(nameB);
        if (pa != pb) return pa < pb;
        return nameA < nameB;
    });

    DragonNest::PrintOut(
        "[*] Batch unpacking " + std::to_string(pakFiles.size()) +
        " PAK archive(s) into: " + DragonNest::PathToUtf8(baseOutDir) + "\n"
    );
    if (mergeIntoGameRes) {
        DragonNest::PrintOut(
            "[i] Target Directory: " + DragonNest::PathToUtf8(baseOutDir) + "\n"
            "[i] Merge Mode: Enabled (All assets unified into 'GameRes'; patches overwrite older files)\n"
        );
    }

    size_t successCount = 0;
    for (size_t i = 0; i < pakFiles.size(); ++i) {
        const auto& pak = pakFiles[i];
        DragonNest::PrintOut(
            "\n===================================================================\n"
            ">>> [" + std::to_string(i + 1) + "/" + std::to_string(pakFiles.size()) +
            "] Archive: " + DragonNest::PathToUtf8(pak.filename()) + "\n"
            "===================================================================\n"
        );

        fs::path targetDir = mergeIntoGameRes ? baseOutDir : (baseOutDir / pak.stem());
        if (HandleUnpack(pak, targetDir, filter, encoding)) {
            successCount++;
        }
    }

    DragonNest::PrintOut(
        "\n===================================================================\n"
        "[+] Batch unpack complete: " + std::to_string(successCount) + "/" + std::to_string(pakFiles.size()) +
        " archives successfully unpacked into: " + DragonNest::PathToUtf8(baseOutDir) + "\n"
        "===================================================================\n"
    );
    return successCount == pakFiles.size();
}

bool HandlePack(
    const fs::path& inDir,
    fs::path outPak,
    bool encrypt = true,
    uint32_t keyId = DragonNest::DEFAULT_DATA_KEY_ID,
    bool oldFormat = false,
    DragonNest::FilenameEncoding encoding = DragonNest::FilenameEncoding::Auto
) {
    if (outPak.empty()) {
        outPak = MakeDefaultPakPath(inDir);
    }

    DragonNest::PrintOut(
        "[*] Packing folder " + DragonNest::PathToUtf8(inDir) +
        " -> " + DragonNest::PathToUtf8(outPak) + "\n"
    );
    return DragonNest::PakArchive::Pack(inDir, outPak, encrypt, keyId, oldFormat, encoding);
}

void ProcessSinglePath(const fs::path& p, const fs::path& exeDir) {
    if (!fs::exists(p)) {
        DragonNest::PrintErr("[-] Error: Path does not exist: " + DragonNest::PathToUtf8(p) + "\n");
        return;
    }

    if (fs::is_directory(p)) {
        // Check if the directory contains any .pak files
        std::vector<fs::path> pakFiles;
        try {
            for (const auto& entry : fs::directory_iterator(p)) {
                if (entry.is_regular_file() && ToLower(DragonNest::PathToUtf8(entry.path().extension())) == ".pak") {
                    pakFiles.push_back(entry.path());
                }
            }
        } catch (...) {}

        if (!pakFiles.empty()) {
            DragonNest::PrintOut(
                "[+] Detected client/directory containing " + std::to_string(pakFiles.size()) +
                " .pak archive(s): " + DragonNest::PathToUtf8(p) + "\n\n"
                "Choose action:\n"
                "  [1] Batch unpack merged into 'GameRes' [Default - Press Enter]\n"
                "  [2] Batch unpack into separate folders per .pak (Resource01/, Resource02/, etc.)\n"
                "  [3] Pack folder into Modern Encrypted .pak (AES-256, Version 11)\n"
                "  [4] Pack folder into Old Unencrypted .pak (Version 10 / Classic)\n"
                "Selection [1]: "
            );
            std::string choice;
            DragonNest::ReadConsoleLineUtf8(choice);
            choice = TrimWhitespace(choice);

            if (choice == "2") {
                fs::path outDir = p / "Unpacked";
                HandleUnpackFolder(p, outDir, "", false);
                return;
            } else if (choice == "3") {
                fs::path outPak = MakeDefaultPakPath(p);
                HandlePack(p, outPak, true, DragonNest::DEFAULT_DATA_KEY_ID, false);
                return;
            } else if (choice == "4" || choice == "old" || choice == "v10") {
                fs::path outPak = MakeDefaultPakPath(p);
                HandlePack(p, outPak, false, DragonNest::DEFAULT_DATA_KEY_ID, true);
                return;
            } else {
                // Default: Batch unpack merged into GameRes
                fs::path gameResDir = p / "GameRes";
                HandleUnpackFolder(p, gameResDir, "", true);
                return;
            }
        }

        // Folder does not contain .pak files -> Pack into PAK
        DragonNest::PrintOut("[+] Detected directory: " + DragonNest::PathToUtf8(p) + "\n");
        fs::path outPak = MakeDefaultPakPath(p);

        DragonNest::PrintOut(
            "\nChoose packing format:\n"
            "  [1] Modern Encrypted (AES-256, Version 11) [Default - Press Enter]\n"
            "  [2] Old Unencrypted (Version 10 / Classic Deflate)\n"
            "Selection [1]: "
        );
        std::string choice;
        DragonNest::ReadConsoleLineUtf8(choice);
        choice = TrimWhitespace(choice);
        bool oldFormat = false;
        bool encrypt = true;
        if (choice == "2" || choice == "old" || choice == "v10" || choice == "no") {
            oldFormat = true;
            encrypt = false;
        }

        HandlePack(p, outPak, encrypt, DragonNest::DEFAULT_DATA_KEY_ID, oldFormat);
    } else if (fs::is_regular_file(p)) {
        std::string ext = ToLower(DragonNest::PathToUtf8(p.extension()));
        if (ext == ".pak") {
            // Dragged a .pak file -> Unpack
            DragonNest::PrintOut("[+] Detected PAK archive: " + DragonNest::PathToUtf8(p) + "\n");
            fs::path outDir = p.parent_path() / p.stem();
            HandleUnpack(p, outDir);
        } else if (ext == ".exe") {
            // Dragged an executable -> Extract keys
            DragonNest::PrintOut("[+] Detected executable binary: " + DragonNest::PathToUtf8(p) + "\n");
            fs::path outKeys = exeDir / "keys.txt";
            HandleExtractKeys(p, outKeys, exeDir);
        } else {
            DragonNest::PrintErr("[-] Unrecognized file type (" + ext + "). Please drag a .pak file, folder, or dragonnest_x64.exe\n");
        }
    }
}

} // anonymous namespace

int main(int argc, char* argv[]) {
    DragonNest::InitConsoleUtf8();
    std::vector<std::string> args = DragonNest::GetCommandLineArgsUtf8(argc, argv);

    fs::path exeDir = GetExeDirectory(args.empty() ? std::string() : args[0]);
    fs::path keysTxtPath = exeDir / "keys.txt";
    bool hasKeysTxt = fs::exists(keysTxtPath) && DragonNest::LoadKeysFromFile(keysTxtPath, DragonNest::g_ActiveKeyTable);
    if (!hasKeysTxt && fs::exists("keys.txt")) {
        keysTxtPath = fs::current_path() / "keys.txt";
        hasKeysTxt = DragonNest::LoadKeysFromFile(keysTxtPath, DragonNest::g_ActiveKeyTable);
    }

    if (args.size() < 2) {
        PrintBanner();
        PrintKeyStatus(hasKeysTxt, keysTxtPath);
        PrintUsage();

        DragonNest::PrintOut(
            "Interactive Mode:\n"
            "Enter path to a .pak file, folder, or executable (or drag and drop into this window):\n> "
        );
        std::string inputPath;
        if (DragonNest::ReadConsoleLineUtf8(inputPath)) {
            inputPath = TrimWhitespace(inputPath);
            // Strip quotes if any
            if (inputPath.size() >= 2 && inputPath.front() == '"' && inputPath.back() == '"') {
                inputPath = inputPath.substr(1, inputPath.size() - 2);
            }
            if (!inputPath.empty()) {
                ProcessSinglePath(DragonNest::Utf8ToPath(inputPath), exeDir);
            }
        }
        WaitIfExplorer();
        return 0;
    }

    std::string cmd = ToLower(args[1]);

    if (cmd == "unpack") {
        if (args.size() < 3) {
            DragonNest::PrintErr(
                "Usage:\n"
                "  dnpacker unpack <archive.pak> [output_dir] [--filter <pattern>] [--encoding <enc>]\n"
                "  dnpacker unpack <folder_with_paks> [output_dir] [--filter <pattern>] [--encoding <enc>]\n"
                "  dnpacker unpack <archive1.pak> <archive2.pak> ...\n"
            );
            return 1;
        }

        std::string filter;
        DragonNest::FilenameEncoding encoding = DragonNest::FilenameEncoding::Auto;
        std::vector<fs::path> paths;

        for (size_t i = 2; i < args.size(); ++i) {
            const std::string& arg = args[i];
            if (arg == "--filter" && i + 1 < args.size()) {
                filter = args[++i];
            } else if (arg == "--encoding" || arg.rfind("--encoding=", 0) == 0) {
                if (!ParseEncodingFlag(args, i, encoding)) {
                    return 1;
                }
            } else if (arg.rfind("--", 0) == 0) {
                // Ignore unknown flags
            } else {
                paths.push_back(DragonNest::Utf8ToPath(arg));
            }
        }

        if (paths.empty()) {
            DragonNest::PrintErr("[-] Error: No input archive or directory provided.\n");
            return 1;
        }

        // Case 1: Single path provided
        if (paths.size() == 1) {
            fs::path p = paths[0];
            if (fs::is_directory(p)) {
                fs::path outDir = p / "GameRes";
                return HandleUnpackFolder(p, outDir, filter, true, encoding) ? 0 : 1;
            } else {
                fs::path outDir = p.parent_path() / p.stem();
                return HandleUnpack(p, outDir, filter, encoding) ? 0 : 1;
            }
        }

        // Case 2: Exactly 2 paths provided, and 2nd path does NOT end in .pak -> treat 2nd as output_dir
        if (paths.size() == 2 && ToLower(DragonNest::PathToUtf8(paths[1].extension())) != ".pak") {
            if (fs::is_directory(paths[0])) {
                return HandleUnpackFolder(paths[0], paths[1], filter, true, encoding) ? 0 : 1;
            } else {
                return HandleUnpack(paths[0], paths[1], filter, encoding) ? 0 : 1;
            }
        }

        // Case 3: Multiple paths provided (batch unpack list of archives or folders)
        size_t success = 0;
        for (const auto& p : paths) {
            if (fs::is_directory(p)) {
                if (HandleUnpackFolder(p, "", filter, true, encoding)) success++;
            } else {
                fs::path targetDir = p.parent_path() / p.stem();
                if (HandleUnpack(p, targetDir, filter, encoding)) success++;
            }
        }
        return (success == paths.size()) ? 0 : 1;
    } else if (cmd == "pack") {
        if (args.size() < 3) {
            DragonNest::PrintErr(
                "Usage: dnpacker pack <folder> [output.pak] [--old] [--no-encrypt] [--key <hex_key_id>] [--encoding <enc>]\n"
            );
            return 1;
        }
        fs::path inDir = DragonNest::Utf8ToPath(args[2]);
        fs::path outPak;
        bool encrypt = true;
        bool oldFormat = false;
        uint32_t keyId = DragonNest::DEFAULT_DATA_KEY_ID;
        DragonNest::FilenameEncoding encoding = DragonNest::FilenameEncoding::Auto;

        for (size_t i = 3; i < args.size(); ++i) {
            const std::string& arg = args[i];
            if (arg == "--no-encrypt" || arg == "--unencrypted") {
                encrypt = false;
                oldFormat = true;
            } else if (arg == "--old" || arg == "--v10") {
                oldFormat = true;
                encrypt = false;
            } else if (arg == "--key" && i + 1 < args.size()) {
                try {
                    keyId = static_cast<uint32_t>(std::stoul(args[++i], nullptr, 16));
                } catch (...) {
                    DragonNest::PrintErr("[-] Error: Invalid hex key ID.\n");
                    return 1;
                }
            } else if (arg == "--encoding" || arg.rfind("--encoding=", 0) == 0) {
                if (!ParseEncodingFlag(args, i, encoding)) {
                    return 1;
                }
            } else if (!arg.empty() && arg[0] != '-' && outPak.empty()) {
                outPak = DragonNest::Utf8ToPath(arg);
            }
        }
        bool ok = HandlePack(inDir, outPak, encrypt, keyId, oldFormat, encoding);
        return ok ? 0 : 1;
    } else if (cmd == "list") {
        if (args.size() < 3) {
            DragonNest::PrintErr("Usage: dnpacker list <archive.pak> [--filter <pattern>] [--encoding <enc>]\n");
            return 1;
        }
        fs::path pakPath = DragonNest::Utf8ToPath(args[2]);
        std::string filter;
        DragonNest::FilenameEncoding encoding = DragonNest::FilenameEncoding::Auto;

        for (size_t i = 3; i < args.size(); ++i) {
            const std::string& arg = args[i];
            if (arg == "--filter" && i + 1 < args.size()) {
                filter = args[++i];
            } else if (arg == "--encoding" || arg.rfind("--encoding=", 0) == 0) {
                if (!ParseEncodingFlag(args, i, encoding)) {
                    return 1;
                }
            }
        }

        DragonNest::PakArchive pak;
        if (!pak.Open(pakPath, encoding)) {
            DragonNest::PrintErr("[-] Failed to open PAK: " + DragonNest::PathToUtf8(pakPath) + "\n");
            return 1;
        }
        pak.List(filter);
        return 0;
    } else if (cmd == "info") {
        if (args.size() < 3) {
            DragonNest::PrintErr("Usage: dnpacker info <archive.pak> [--encoding <enc>]\n");
            return 1;
        }
        fs::path pakPath = DragonNest::Utf8ToPath(args[2]);
        DragonNest::FilenameEncoding encoding = DragonNest::FilenameEncoding::Auto;
        for (size_t i = 3; i < args.size(); ++i) {
            const std::string& arg = args[i];
            if (arg == "--encoding" || arg.rfind("--encoding=", 0) == 0) {
                if (!ParseEncodingFlag(args, i, encoding)) {
                    return 1;
                }
            }
        }

        DragonNest::PakArchive pak;
        if (!pak.Open(pakPath, encoding)) {
            DragonNest::PrintErr("[-] Failed to open PAK: " + DragonNest::PathToUtf8(pakPath) + "\n");
            return 1;
        }
        pak.PrintInfo();
        return 0;
    } else if (cmd == "extract-keys") {
        if (args.size() < 3) {
            DragonNest::PrintErr("Usage: dnpacker extract-keys <dragonnest_x64.exe> [output_keys.txt]\n");
            return 1;
        }
        fs::path exePath = DragonNest::Utf8ToPath(args[2]);
        fs::path outTxt = (args.size() >= 4) ? DragonNest::Utf8ToPath(args[3]) : (exeDir / "keys.txt");
        bool ok = HandleExtractKeys(exePath, outTxt, exeDir);
        return ok ? 0 : 1;
    } else if (cmd == "-h" || cmd == "--help" || cmd == "/help" || cmd == "/?") {
        PrintBanner();
        PrintKeyStatus(hasKeysTxt, keysTxtPath);
        PrintUsage();
        return 0;
    }

    // Otherwise, treat arguments as Drag & Drop items (files or folders)
    PrintBanner();
    PrintKeyStatus(hasKeysTxt, keysTxtPath);
    for (size_t i = 1; i < args.size(); ++i) {
        ProcessSinglePath(DragonNest::Utf8ToPath(args[i]), exeDir);
    }

    WaitIfExplorer();
    return 0;
}
