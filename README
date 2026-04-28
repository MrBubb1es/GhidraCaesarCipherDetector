# Caesar Cipher Detector (Ghidra Script)

A Ghidra script for detecting and decoding Caesar-ciphered strings in binaries. It automatically tests all 25 shifts, scores likely candidates, and annotates results directly in the disassembly.

## Features

* Scans defined strings in a program for Caesar cipher obfuscation
* Tries all 25 offsets (including ROT13)
* Scores decoded results using heuristics (printability, common words, Windows/malware patterns)
* Adds plate comments in Ghidra with top decoding candidates
* Multiple modes:

  * **Auto Scan** – analyze all strings
  * **Manual** – test a user-provided string
  * **By Address** – decode a string at a specific address

## Installation

1. Download or clone this repository
2. Copy `CaesarCipherDetector.py` into your Ghidra scripts directory:

   * Default:

     ```
     <GHIDRA_INSTALL_DIR>/ghidra_scripts/
     ```
   * Or add a custom script directory via:

     ```
     Window → Script Manager → Script Directories
     ```

## Usage

1. Open your binary in Ghidra
2. Go to:

   ```
   Window → Script Manager
   ```
3. Locate and run:

   ```
   CaesarCipherDetector.py
   ```
4. Choose a mode when prompted:

   * **Auto Scan** (recommended)
   * **Manual**
   * **By Address**

## Output

* Results are printed in the Ghidra console
* Top candidates are added as plate comments at the corresponding addresses