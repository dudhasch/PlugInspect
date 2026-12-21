# Letters of other scripts that look like a Latin letter: code point to the Latin letter it
# imitates. PI514 (homoglyph) reports a word that mixes Latin letters with one of these, for
# example "B<U+0430>sh" for Bash. A word wholly in another script is not reported.
#
# This is a hand-picked subset of the Unicode confusables table: the letters that pass for a
# Latin one in a common font. Symbols that merely appear next to Latin letters in formulas
# (Greek pi, mu, lambda, delta, sigma) are deliberately absent. Full-width Latin letters
# (U+FF21 to U+FF5A) and mathematical alphanumerics (U+1D400 to U+1D7FF) are handled by range
# in the code and need no entry here.
#
# The file stays ASCII: keys are code points. They are quoted because PSScriptAnalyzer 1.25.0
# stops with a NullReferenceException on a data file whose keys are numbers
# (PowerShell/PSScriptAnalyzer#2305); the loader turns them into integers.
@{
    # --- Cyrillic -----------------------------------------------------------------------
    '0x0430' = 'a'; '0x0410' = 'A'
    '0x0441' = 'c'; '0x0421' = 'C'
    '0x0435' = 'e'; '0x0415' = 'E'
    '0x043E' = 'o'; '0x041E' = 'O'
    '0x0440' = 'p'; '0x0420' = 'P'
    '0x0445' = 'x'; '0x0425' = 'X'
    '0x0443' = 'y'; '0x0423' = 'Y'
    '0x04AF' = 'y'; '0x04AE' = 'Y'
    '0x0456' = 'i'; '0x0406' = 'I'
    '0x0458' = 'j'; '0x0408' = 'J'
    '0x0455' = 's'; '0x0405' = 'S'
    '0x04BB' = 'h'; '0x04BA' = 'H'
    '0x043D' = 'h'; '0x041D' = 'H'
    '0x043A' = 'k'; '0x041A' = 'K'
    '0x043C' = 'm'; '0x041C' = 'M'
    '0x0442' = 't'; '0x0422' = 'T'
    '0x044C' = 'b'; '0x042C' = 'b'
    '0x0412' = 'B'
    '0x043F' = 'n'
    '0x0438' = 'u'
    '0x0475' = 'v'; '0x0474' = 'V'
    '0x0461' = 'w'; '0x0460' = 'W'
    '0x051D' = 'w'; '0x051C' = 'W'
    '0x0501' = 'd'; '0x0500' = 'D'
    '0x050D' = 'g'; '0x050C' = 'G'
    '0x04CF' = 'l'; '0x04C0' = 'I'
    '0x051B' = 'q'; '0x051A' = 'Q'
    '0x0433' = 'r'

    # --- Greek --------------------------------------------------------------------------
    '0x03B1' = 'a'; '0x0391' = 'A'
    '0x03F2' = 'c'; '0x03F9' = 'C'
    '0x03B5' = 'e'; '0x0395' = 'E'
    '0x03BF' = 'o'; '0x039F' = 'O'
    '0x03C1' = 'p'; '0x03A1' = 'P'
    '0x03C7' = 'x'; '0x03A7' = 'X'
    '0x03B3' = 'y'; '0x03A5' = 'Y'
    '0x03B9' = 'i'; '0x0399' = 'I'
    '0x03F3' = 'j'; '0x037F' = 'J'
    '0x0397' = 'H'
    '0x03BA' = 'k'; '0x039A' = 'K'
    '0x039C' = 'M'
    '0x03C4' = 't'; '0x03A4' = 'T'
    '0x0392' = 'B'
    '0x03B7' = 'n'; '0x039D' = 'N'
    '0x03C5' = 'u'
    '0x03BD' = 'v'
    '0x03C9' = 'w'
    '0x0396' = 'Z'

    # --- Armenian -----------------------------------------------------------------------
    '0x0561' = 'w'
    '0x0570' = 'h'
    '0x0578' = 'n'
    '0x057D' = 'u'; '0x054D' = 'U'
    '0x0585' = 'o'; '0x0555' = 'O'
    '0x0581' = 'g'
    '0x0575' = 'j'
    '0x0566' = 'q'
    '0x054F' = 'S'
    '0x053C' = 'L'

    # --- Cherokee (upper-case forms; they imitate Latin capitals) ---------------------------
    '0x13A0' = 'D'; '0x13A1' = 'R'; '0x13A2' = 'T'; '0x13A5' = 'i'; '0x13A9' = 'Y'
    '0x13AA' = 'A'; '0x13AB' = 'J'; '0x13AC' = 'E'; '0x13B3' = 'W'; '0x13B7' = 'M'
    '0x13BB' = 'H'; '0x13BD' = 'Y'; '0x13C0' = 'G'; '0x13C3' = 'Z'; '0x13CF' = 'b'
    '0x13D2' = 'R'; '0x13D9' = 'V'; '0x13DA' = 'S'; '0x13DE' = 'L'; '0x13DF' = 'C'
    '0x13E2' = 'P'; '0x13E6' = 'K'; '0x13EB' = 'W'; '0x13F4' = 'B'
}
