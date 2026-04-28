# CaesarCipherDetector.py
# Ghidra script to detect and decode Caesar-ciphered strings in a binary.
# Tries all 25 offsets, scores each decoded candidate, and annotates the
# disassembly with plate comments showing likely decodings.
#
# Usage: Run from Ghidra's Script Manager (Window > Script Manager > Run Script)
# Results are printed to the Ghidra console and added as plate comments
# at each candidate string's address.
#
# @author  MrBubblezsz
# @category Malware Analysis

from ghidra.program.model.data import StringDataType
from ghidra.program.model.listing import CodeUnit
from ghidra.util.exception import CancelledException

MIN_LEN = 5
SCORE_THRESHOLD = 2
OFFSETS = [i for i in range(1, 26)]

WINDOWS_PATTERNS = [
    ".dll", ".exe", ".bat", ".sys", ".vbs", ".tmp",
    "HKEY", "HKCU", "HKLM", "CurrentVersion", "Software",
    "Windows", "System32", "SysWOW64", "Sys32",
    "http", "https", "smtp", "mail",
    "GET", "POST", "Host",
    "regedit", "taskmgr",
    "password", "passwd", "login",
    "kernel32", "ntdll",
    "user32", "root", "dir",
]

ENGLISH_WORDS = {
    "the", "and", "not", "for", "are",
    "this", "with", "from", "that", "have",
    "will", "been", "they", "file", "path",
    "name", "type", "data", "key", "run",
    "new", "get", "set",
}

### Core decode / score functions ###

def caesar_decode_char(c, offset):
    """Shift a single character by offset within its case class.
    Non-alpha characters are returned unchanged."""
    if 'A' <= c <= 'Z':
        return chr((ord(c) - ord('A') - offset) % 26 + ord('A'))
    if 'a' <= c <= 'z':
        return chr((ord(c) - ord('a') - offset) % 26 + ord('a'))
    return c
 
 
def caesar_decode(s, offset):
    """Decode an entire string with the given Caesar offset."""
    return ''.join(caesar_decode_char(c, offset) for c in s)
 
 
def printable_ratio(s):
    """Fraction of characters that are printable ASCII (0x20-0x7e)."""
    if not s:
        return 0.0
    printable = sum(1 for c in s if 0x20 <= ord(c) <= 0x7e)
    return printable / float(len(s))
 
 
def score_candidate(decoded):
    """Return an integer score for a decoded string candidate.
 
    Scoring rules:
      +3  for each Windows/malware pattern found
      +2  if printable ratio >= 0.90
      +1  for each common English word found (max +2 total)
      -1  if printable ratio < 0.70  (likely garbage decode)
    """
    score = 0
    lower = decoded.lower()
 
    for pattern in WINDOWS_PATTERNS:
        if pattern.lower() in lower:
            score += 3
 
    ratio = printable_ratio(decoded)
    if ratio >= 0.90:
        score += 2
    elif ratio < 0.70:
        score -= 1
 
    word_hits = 0
    for word in ENGLISH_WORDS:
        if word in lower.split() or (' ' + word + ' ') in (' ' + lower + ' '):
            score += 1
            word_hits += 1
            if word_hits >= 2:
                break
 
    return score
 
 
def looks_already_decoded(s):
    """Return True if the string already looks like plain text."""
    if printable_ratio(s) < 0.85:
        return False
    has_space_or_punct = any(c in s for c in ' .,;:!?/\\-_()[]{}')
    lower = s.lower()
    has_pattern = any(p.lower() in lower for p in WINDOWS_PATTERNS)
    return has_space_or_punct or has_pattern
 
 
def decode_and_rank(raw):
    """Return all 25 (score, offset, decoded) tuples sorted best-first."""
    results = []
    for offset in OFFSETS:
        decoded = caesar_decode(raw, offset)
        s = score_candidate(decoded)
        results.append((s, offset, decoded))
    results.sort(key=lambda t: (-t[0], -1 if t[1] == 13 else t[1])) # Put ROT13 first if it has high score
    return results
 
 
def print_results(raw, results):
    """Print a ranked decode table to the Ghidra console."""
    print("=" * 70)
    print("Raw: {}".format(raw))
    print("=" * 70)
    for s, off, dec in results:
        marker = " <-- ROT13" if off == 13 else ""
        print("  offset={:2d}  score={:3d}  {}{}".format(off, s, dec, marker))
    print("")
 
 
### Ghidra helpers ###
 
def get_all_defined_strings(program):
    """Yield (address, string_value) for every defined string in the program."""
    listing = program.getListing()
    data_iter = listing.getDefinedData(True)
    while data_iter.hasNext():
        d = data_iter.next()
        if isinstance(d.getDataType(), StringDataType):
            try:
                val = d.getValue()
                if val is not None:
                    yield d.getMinAddress(), str(val)
            except Exception:
                pass
 
def get_string_at_address(program, address):
    """Return the string value defined at address, or None if not found.
 
    Tries the exact address first, then the containing code unit, so the
    user can enter either the first byte of the string or any address that
    Ghidra's listing considers part of the same data item.
    """
    listing = program.getListing()
 
    for getter in (listing.getDataAt, listing.getDataContaining):
        try:
            d = getter(address)
            if d is not None and isinstance(d.getDataType(), StringDataType):
                val = d.getValue()
                if val is not None:
                    return d.getMinAddress(), str(val)
        except Exception:
            pass
 
    return None, None
 
def set_plate_comment(program, address, comment):
    """Set a plate comment at the given address, appending if one exists."""
    listing = program.getListing()
    cu = listing.getCodeUnitAt(address)
    if cu is None:
        cu = listing.getCodeUnitContaining(address)
    if cu is None:
        return
    cu.setComment(CodeUnit.PLATE_COMMENT, comment)
 
def build_plate_comment(raw, results):
    """Build the plate comment string from a ranked results list."""
    lines = ["[Caesar Detector] Raw: {}".format(raw)]
    for s, off, dec in results[:3]:
        marker = " (ROT13)" if off == 13 else ""
        lines.append("  offset={} score={}{}: {}".format(off, s, marker, dec))
    return "\n".join(lines)
 
 
### Mode Implementations ###
 
def run_auto_scan(program):
    """Iterate through all defined strings and attempt to decode them using Caesar cipher."""
    
    print("=" * 70)
    print("Caesar Cipher Detector  --  AUTO SCAN")
    print("Program : {}".format(program.getName()))
    print("Min len : {}  |  Score threshold : {}".format(MIN_LEN, SCORE_THRESHOLD))
    print("=" * 70)
 
    total_strings = 0
    total_candidates = 0
 
    for address, raw in get_all_defined_strings(program):
        total_strings += 1
 
        if len(raw) < MIN_LEN:
            continue
        if looks_already_decoded(raw):
            continue
 
        results = decode_and_rank(raw)
        best_score = results[0][0]
 
        if best_score < SCORE_THRESHOLD:
            continue
 
        total_candidates += 1
        above_threshold = [t for t in results if t[0] >= SCORE_THRESHOLD]
 
        print("\n[+] Address : {}".format(address))
        print("    Raw     : {}".format(raw))
        for s, off, dec in above_threshold[:3]:
            marker = " <-- ROT13" if off == 13 else ""
            print("    offset={:2d}  score={:2d}  decoded: {}{}".format(
                off, s, dec, marker))
 
        set_plate_comment(program, address,
                          build_plate_comment(raw, above_threshold))
 
    print("\n" + "=" * 70)
    print("Strings examined : {}".format(total_strings))
    print("Candidates found : {}".format(total_candidates))
    print("=" * 70)
 
def run_manual():
    """Run the manual mode, allowing the user to input strings to decode."""
    
    while True:
        try:
            raw = askString(
                "Caesar Cipher Decoder -- Manual",
                "Enter string to decode (cancel or leave blank to exit):"
            )
        except CancelledException:
            print("[Caesar Detector] Manual mode cancelled.")
            break
 
        if raw is None or raw.strip() == "":
            print("[Caesar Detector] Empty input -- exiting manual mode.")
            break
 
        results = decode_and_rank(raw)
        print_results(raw, results)
 
def run_by_address(program):
    """Run the by-address mode, allowing the user to input an address to decode."""
    
    af = program.getAddressFactory()
 
    while True:
        try:
            addr_str = askString(
                "Caesar Cipher Decoder -- By Address",
                "Enter address (e.g. 004a244c) -- cancel or leave blank to exit:"
            )
        except CancelledException:
            print("[Caesar Detector] By-address mode cancelled.")
            break
 
        if addr_str is None or addr_str.strip() == "":
            print("[Caesar Detector] Empty input -- exiting by-address mode.")
            break
 
        # Parse the address string tolerantly: strip leading 0x if present.
        addr_str = addr_str.strip()
        if addr_str.lower().startswith("0x"):
            addr_str = addr_str[2:]
 
        try:
            address = af.getAddress(addr_str)
        except Exception:
            print("[!] Could not parse address '{}' -- try again.".format(addr_str))
            continue
 
        if address is None:
            print("[!] Invalid address '{}' -- try again.".format(addr_str))
            continue
 
        canonical_addr, raw = get_string_at_address(program, address)
 
        if raw is None:
            print("[!] No string defined at address {}.".format(addr_str))
            print("    Tip: in Ghidra's listing view, right-click the byte and")
            print("    choose Data > string to define it first.")
            continue
 
        results = decode_and_rank(raw)
 
        print("\n[+] Address : {}".format(canonical_addr))
        print_results(raw, results)
 
        # Write plate comment with the top 3 candidates.
        set_plate_comment(program, canonical_addr,
                          build_plate_comment(raw, results))
        print("[+] Plate comment written at {}.".format(canonical_addr))
 
 
### Entry point ###
 
def run():
    try:
        choice = askChoice(
            "Caesar Cipher Detector",
            "Select mode:",
            [
                "Auto Scan (all strings)",
                "Manual (enter a specific string)",
                "By Address (decode string at a given address)",
            ],
            "Auto Scan (all strings)"
        )
    except CancelledException:
        print("[Caesar Detector] Cancelled.")
        return
 
    if choice == "Manual (enter a specific string)":
        run_manual()
    elif choice == "By Address (decode string at a given address)":
        run_by_address(currentProgram)
    else:
        run_auto_scan(currentProgram)
 
 
run()
