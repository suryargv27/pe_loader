# PE Loader

A Windows PE (Portable Executable) loader that loads PE files directly into memory from a remote URL and executes them without writing to disk. This project demonstrates low-level Windows programming techniques including PE parsing, memory management, relocation handling, and import resolution.

## Overview

The PE Loader is a tool that:
- Downloads PE executables from remote URLs over HTTP
- Parses PE file structure (headers, sections, relocations, imports)
- Maps the PE file into virtual memory
- Applies base relocations for ASLR compatibility
- Resolves imported DLL functions dynamically
- Executes the loaded PE from memory

This technique is commonly used in:
- Malware analysis and research
- Defensive security tools
- In-memory code execution scenarios
- Direct execution without disk artifacts

## Features

### PE Parsing & Mapping
- Reads and validates DOS headers and NT headers (64-bit)
- Maps PE sections into virtual memory with correct alignment
- Handles multiple sections with proper size calculations

### Relocation Handling
- Applies base relocations when PE is loaded at a different address than preferred base
- Supports `IMAGE_REL_BASED_DIR64` relocation type
- Handles ASLR-enabled executables

### Import Resolution
- Dynamically loads required DLLs using `LoadLibraryA`
- Resolves imported functions by name and ordinal
- Populates the Import Address Table (IAT)

### Obfuscation
- Includes XOR encryption (key: 0x5A) for API names and URLs
- Runtime decryption of sensitive strings
- Reduces detection by static analysis tools

## Project Files

### Source Code
- **pe.cpp** - Main PE loader with obfuscated API calls and encrypted strings
- **pes.cpp** - Alternative PE loader with verbose logging and debug output
- **peb.h** - PEB (Process Environment Block) structures and utilities
- **enc.py** - Python utility for XOR-encrypting strings and API names

### Compiled
- **peloader.exe** - Compiled executable of the PE loader

## Building

### Requirements
- Windows SDK (for Windows headers)
- C++ compiler with Windows API support (MSVC recommended)
- WinInet library for HTTP downloads

### Compilation
```bash
cl.exe pe.cpp /link wininet.lib kernel32.lib
cl.exe pes.cpp /link wininet.lib kernel32.lib
```

Or use the provided build script:
```bash
./run
```

## Usage

```cpp
LoadPEInMemory();
```

The loader will:
1. Open an Internet session with a user-agent string
2. Download the PE file from the hardcoded URL
3. Parse the PE headers
4. Allocate virtual memory
5. Map sections and apply relocations
6. Resolve imports
7. Set proper memory protections
8. Call the entry point

## Technical Details

### PE File Structure Handling

```
DOS Header (64 bytes)
  └─> NT Headers (determined by e_lfanew offset)
      ├─> File Header (20 bytes)
      └─> Optional Header (240 bytes for 64-bit)
          ├─> Sections
          ├─> Relocations (BASE_RELOC)
          └─> Imports (Import Descriptors)
```

### Memory Protection Mapping

The loader applies appropriate memory protections based on section characteristics:
- **Executable + Readable** → `PAGE_EXECUTE_READ`
- **Executable + Readable + Writable** → `PAGE_EXECUTE_READWRITE`
- **Readable only** → `PAGE_READONLY`
- **Readable + Writable** → `PAGE_READWRITE`

### Obfuscation (pe.cpp)

The main loader obfuscates sensitive strings using XOR encryption:
- All Windows API names are encrypted
- URLs are encrypted
- Module names are encrypted
- Runtime decryption happens before use

### Debug Logging (pes.cpp)

The alternate version includes detailed console output:
- Section mapping information
- Relocation application status
- DLL loading progress
- Function resolution details
- Memory addresses and sizes

## Security Considerations

⚠️ **Warning**: This code is for educational and authorized security research purposes only.

- **Detection**: This technique may be flagged by antivirus and EDR solutions
- **Execution**: Requires administrative privileges for full functionality
- **Obfuscation**: XOR with fixed key (0x5A) is easily reversible
- **User-Agent**: Can be customized to evade detection

## Strings Encryption

Use `enc.py` to encrypt additional strings:

```bash
python enc.py
```

The script generates encrypted C array definitions for use in the loader.

## References

- Microsoft PE Format Documentation
- Windows API Documentation (WinInet, Virtual Memory)
- PE File Format Specification (Portable Executable)

## Author

Created for security research and educational purposes.

## Disclaimer

This project is provided for educational and authorized security research only. Unauthorized use of code execution techniques is illegal. Users are responsible for complying with all applicable laws and regulations.
