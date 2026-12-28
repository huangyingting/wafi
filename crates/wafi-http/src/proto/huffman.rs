//! The Huffman code of RFC 7541 Appendix B, which HPACK (RFC 7541 §5.2,
//! `crate::proto::h2::hpack`) and QPACK (RFC 9204 §4.1.2,
//! `crate::proto::h3::qpack`) share: the encoder, its exact length, and a
//! strict, bounded decoder (a compile-time 4-bit-nibble state machine).

/// Why a Huffman string was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HuffmanError {
    /// EOS inside the string, padding over 7 bits, or padding not all ones.
    Invalid,
    /// The decoded string would exceed the caller's bound.
    TooLong,
}

// ---------------------------------------------------------------------------
// RFC 7541 Appendix B: Canonical Huffman Table & Compile-Time 4-Bit DFA
// ---------------------------------------------------------------------------

/// RFC 7541 Appendix B canonical Huffman codes `(lsb_aligned_code, bit_len)`
/// for symbols `0..=255` and EOS (`256`).
pub const HUFFMAN_ENCODE_TABLE: [(u32, u8); 257] = [
    (0x0000_1ff8, 13), // 0
    (0x007f_ffd8, 23), // 1
    (0x0fff_ffe2, 28), // 2
    (0x0fff_ffe3, 28), // 3
    (0x0fff_ffe4, 28), // 4
    (0x0fff_ffe5, 28), // 5
    (0x0fff_ffe6, 28), // 6
    (0x0fff_ffe7, 28), // 7
    (0x0fff_ffe8, 28), // 8
    (0x00ff_ffea, 24), // 9
    (0x3fff_fffc, 30), // 10
    (0x0fff_ffe9, 28), // 11
    (0x0fff_ffea, 28), // 12
    (0x3fff_fffd, 30), // 13
    (0x0fff_ffeb, 28), // 14
    (0x0fff_ffec, 28), // 15
    (0x0fff_ffed, 28), // 16
    (0x0fff_ffee, 28), // 17
    (0x0fff_ffef, 28), // 18
    (0x0fff_fff0, 28), // 19
    (0x0fff_fff1, 28), // 20
    (0x0fff_fff2, 28), // 21
    (0x3fff_fffe, 30), // 22
    (0x0fff_fff3, 28), // 23
    (0x0fff_fff4, 28), // 24
    (0x0fff_fff5, 28), // 25
    (0x0fff_fff6, 28), // 26
    (0x0fff_fff7, 28), // 27
    (0x0fff_fff8, 28), // 28
    (0x0fff_fff9, 28), // 29
    (0x0fff_fffa, 28), // 30
    (0x0fff_fffb, 28), // 31
    (0x0000_0014, 6),  // 32 ' '
    (0x0000_03f8, 10), // 33 '!'
    (0x0000_03f9, 10), // 34 '"'
    (0x0000_0ffa, 12), // 35 '#'
    (0x0000_1ff9, 13), // 36 '$'
    (0x0000_0015, 6),  // 37 '%'
    (0x0000_00f8, 8),  // 38 '&'
    (0x0000_07fa, 11), // 39 '\''
    (0x0000_03fa, 10), // 40 '('
    (0x0000_03fb, 10), // 41 ')'
    (0x0000_00f9, 8),  // 42 '*'
    (0x0000_07fb, 11), // 43 '+'
    (0x0000_00fa, 8),  // 44 ','
    (0x0000_0016, 6),  // 45 '-'
    (0x0000_0017, 6),  // 46 '.'
    (0x0000_0018, 6),  // 47 '/'
    (0x0000_0000, 5),  // 48 '0'
    (0x0000_0001, 5),  // 49 '1'
    (0x0000_0002, 5),  // 50 '2'
    (0x0000_0019, 6),  // 51 '3'
    (0x0000_001a, 6),  // 52 '4'
    (0x0000_001b, 6),  // 53 '5'
    (0x0000_001c, 6),  // 54 '6'
    (0x0000_001d, 6),  // 55 '7'
    (0x0000_001e, 6),  // 56 '8'
    (0x0000_001f, 6),  // 57 '9'
    (0x0000_005c, 7),  // 58 ':'
    (0x0000_00fb, 8),  // 59 ';'
    (0x0000_7ffc, 15), // 60 '<'
    (0x0000_0020, 6),  // 61 '='
    (0x0000_0ffb, 12), // 62 '>'
    (0x0000_03fc, 10), // 63 '?'
    (0x0000_1ffa, 13), // 64 '@'
    (0x0000_0021, 6),  // 65 'A'
    (0x0000_005d, 7),  // 66 'B'
    (0x0000_005e, 7),  // 67 'C'
    (0x0000_005f, 7),  // 68 'D'
    (0x0000_0060, 7),  // 69 'E'
    (0x0000_0061, 7),  // 70 'F'
    (0x0000_0062, 7),  // 71 'G'
    (0x0000_0063, 7),  // 72 'H'
    (0x0000_0064, 7),  // 73 'I'
    (0x0000_0065, 7),  // 74 'J'
    (0x0000_0066, 7),  // 75 'K'
    (0x0000_0067, 7),  // 76 'L'
    (0x0000_0068, 7),  // 77 'M'
    (0x0000_0069, 7),  // 78 'N'
    (0x0000_006a, 7),  // 79 'O'
    (0x0000_006b, 7),  // 80 'P'
    (0x0000_006c, 7),  // 81 'Q'
    (0x0000_006d, 7),  // 82 'R'
    (0x0000_006e, 7),  // 83 'S'
    (0x0000_006f, 7),  // 84 'T'
    (0x0000_0070, 7),  // 85 'U'
    (0x0000_0071, 7),  // 86 'V'
    (0x0000_0072, 7),  // 87 'W'
    (0x0000_00fc, 8),  // 88 'X'
    (0x0000_0073, 7),  // 89 'Y'
    (0x0000_00fd, 8),  // 90 'Z'
    (0x0000_1ffb, 13), // 91 '['
    (0x0007_fff0, 19), // 92 '\\'
    (0x0000_1ffc, 13), // 93 ']'
    (0x0000_3ffc, 14), // 94 '^'
    (0x0000_0022, 6),  // 95 '_'
    (0x0000_7ffd, 15), // 96 '`'
    (0x0000_0003, 5),  // 97 'a'
    (0x0000_0023, 6),  // 98 'b'
    (0x0000_0004, 5),  // 99 'c'
    (0x0000_0024, 6),  // 100 'd'
    (0x0000_0005, 5),  // 101 'e'
    (0x0000_0025, 6),  // 102 'f'
    (0x0000_0026, 6),  // 103 'g'
    (0x0000_0027, 6),  // 104 'h'
    (0x0000_0006, 5),  // 105 'i'
    (0x0000_0074, 7),  // 106 'j'
    (0x0000_0075, 7),  // 107 'k'
    (0x0000_0028, 6),  // 108 'l'
    (0x0000_0029, 6),  // 109 'm'
    (0x0000_002a, 6),  // 110 'n'
    (0x0000_0007, 5),  // 111 'o'
    (0x0000_002b, 6),  // 112 'p'
    (0x0000_0076, 7),  // 113 'q'
    (0x0000_002c, 6),  // 114 'r'
    (0x0000_0008, 5),  // 115 's'
    (0x0000_0009, 5),  // 116 't'
    (0x0000_002d, 6),  // 117 'u'
    (0x0000_0077, 7),  // 118 'v'
    (0x0000_0078, 7),  // 119 'w'
    (0x0000_0079, 7),  // 120 'x'
    (0x0000_007a, 7),  // 121 'y'
    (0x0000_007b, 7),  // 122 'z'
    (0x0000_7ffe, 15), // 123 '{'
    (0x0000_07fc, 11), // 124 '|'
    (0x0000_3ffd, 14), // 125 '}'
    (0x0000_1ffd, 13), // 126 '~'
    (0x0fff_fffc, 28), // 127
    (0x000f_ffe6, 20), // 128
    (0x003f_ffd2, 22), // 129
    (0x000f_ffe7, 20), // 130
    (0x000f_ffe8, 20), // 131
    (0x003f_ffd3, 22), // 132
    (0x003f_ffd4, 22), // 133
    (0x003f_ffd5, 22), // 134
    (0x007f_ffd9, 23), // 135
    (0x003f_ffd6, 22), // 136
    (0x007f_ffda, 23), // 137
    (0x007f_ffdb, 23), // 138
    (0x007f_ffdc, 23), // 139
    (0x007f_ffdd, 23), // 140
    (0x007f_ffde, 23), // 141
    (0x00ff_ffeb, 24), // 142
    (0x007f_ffdf, 23), // 143
    (0x00ff_ffec, 24), // 144
    (0x00ff_ffed, 24), // 145
    (0x003f_ffd7, 22), // 146
    (0x007f_ffe0, 23), // 147
    (0x00ff_ffee, 24), // 148
    (0x007f_ffe1, 23), // 149
    (0x007f_ffe2, 23), // 150
    (0x007f_ffe3, 23), // 151
    (0x007f_ffe4, 23), // 152
    (0x001f_ffdc, 21), // 153
    (0x003f_ffd8, 22), // 154
    (0x007f_ffe5, 23), // 155
    (0x003f_ffd9, 22), // 156
    (0x007f_ffe6, 23), // 157
    (0x007f_ffe7, 23), // 158
    (0x00ff_ffef, 24), // 159
    (0x003f_ffda, 22), // 160
    (0x001f_ffdd, 21), // 161
    (0x000f_ffe9, 20), // 162
    (0x003f_ffdb, 22), // 163
    (0x003f_ffdc, 22), // 164
    (0x007f_ffe8, 23), // 165
    (0x007f_ffe9, 23), // 166
    (0x001f_ffde, 21), // 167
    (0x007f_ffea, 23), // 168
    (0x003f_ffdd, 22), // 169
    (0x003f_ffde, 22), // 170
    (0x00ff_fff0, 24), // 171
    (0x001f_ffdf, 21), // 172
    (0x003f_ffdf, 22), // 173
    (0x007f_ffeb, 23), // 174
    (0x007f_ffec, 23), // 175
    (0x001f_ffe0, 21), // 176
    (0x001f_ffe1, 21), // 177
    (0x003f_ffe0, 22), // 178
    (0x001f_ffe2, 21), // 179
    (0x007f_ffed, 23), // 180
    (0x003f_ffe1, 22), // 181
    (0x007f_ffee, 23), // 182
    (0x007f_ffef, 23), // 183
    (0x000f_ffea, 20), // 184
    (0x003f_ffe2, 22), // 185
    (0x003f_ffe3, 22), // 186
    (0x003f_ffe4, 22), // 187
    (0x007f_fff0, 23), // 188
    (0x003f_ffe5, 22), // 189
    (0x003f_ffe6, 22), // 190
    (0x007f_fff1, 23), // 191
    (0x03ff_ffe0, 26), // 192
    (0x03ff_ffe1, 26), // 193
    (0x000f_ffeb, 20), // 194
    (0x0007_fff1, 19), // 195
    (0x003f_ffe7, 22), // 196
    (0x007f_fff2, 23), // 197
    (0x003f_ffe8, 22), // 198
    (0x01ff_ffec, 25), // 199
    (0x03ff_ffe2, 26), // 200
    (0x03ff_ffe3, 26), // 201
    (0x03ff_ffe4, 26), // 202
    (0x07ff_ffde, 27), // 203
    (0x07ff_ffdf, 27), // 204
    (0x03ff_ffe5, 26), // 205
    (0x00ff_fff1, 24), // 206
    (0x01ff_ffed, 25), // 207
    (0x0007_fff2, 19), // 208
    (0x001f_ffe3, 21), // 209
    (0x03ff_ffe6, 26), // 210
    (0x07ff_ffe0, 27), // 211
    (0x07ff_ffe1, 27), // 212
    (0x03ff_ffe7, 26), // 213
    (0x07ff_ffe2, 27), // 214
    (0x00ff_fff2, 24), // 215
    (0x001f_ffe4, 21), // 216
    (0x001f_ffe5, 21), // 217
    (0x03ff_ffe8, 26), // 218
    (0x03ff_ffe9, 26), // 219
    (0x0fff_fffd, 28), // 220
    (0x07ff_ffe3, 27), // 221
    (0x07ff_ffe4, 27), // 222
    (0x07ff_ffe5, 27), // 223
    (0x000f_ffec, 20), // 224
    (0x00ff_fff3, 24), // 225
    (0x000f_ffed, 20), // 226
    (0x001f_ffe6, 21), // 227
    (0x003f_ffe9, 22), // 228
    (0x001f_ffe7, 21), // 229
    (0x001f_ffe8, 21), // 230
    (0x007f_fff3, 23), // 231
    (0x003f_ffea, 22), // 232
    (0x003f_ffeb, 22), // 233
    (0x01ff_ffee, 25), // 234
    (0x01ff_ffef, 25), // 235
    (0x00ff_fff4, 24), // 236
    (0x00ff_fff5, 24), // 237
    (0x03ff_ffea, 26), // 238
    (0x007f_fff4, 23), // 239
    (0x03ff_ffeb, 26), // 240
    (0x07ff_ffe6, 27), // 241
    (0x03ff_ffec, 26), // 242
    (0x03ff_ffed, 26), // 243
    (0x07ff_ffe7, 27), // 244
    (0x07ff_ffe8, 27), // 245
    (0x07ff_ffe9, 27), // 246
    (0x07ff_ffea, 27), // 247
    (0x07ff_ffeb, 27), // 248
    (0x0fff_fffe, 28), // 249
    (0x07ff_ffec, 27), // 250
    (0x07ff_ffed, 27), // 251
    (0x07ff_ffee, 27), // 252
    (0x07ff_ffef, 27), // 253
    (0x07ff_fff0, 27), // 254
    (0x03ff_ffee, 26), // 255
    (0x3fff_ffff, 30), // 256 EOS
];

const FLAG_EMIT: u8 = 0x01;
const FLAG_ACCEPTED: u8 = 0x02;
const FLAG_FAIL: u8 = 0x04;

/// Packed 4-bit nibble DFA transition entry.
/// Because the shortest RFC 7541 Huffman code is 5 bits, every 4-bit nibble
/// completes at most one symbol.
#[derive(Clone, Copy)]
struct DecodeEntry {
    next_state: u8,
    sym: u8,
    flags: u8,
}

const fn build_huffman_decode_table() -> [[DecodeEntry; 16]; 256] {
    // Full binary tree with 257 leaves has exactly 256 internal nodes (0..=255).
    // Leaf values are encoded as `0x100 + sym` (0x100..=0x200; EOS = 0x200).
    let mut children = [[0u16; 2]; 256];
    let mut next_node: usize = 1;

    let mut sym: usize = 0;
    while sym < 257 {
        let (code, bit_len) = HUFFMAN_ENCODE_TABLE[sym];
        let mut cur: usize = 0;
        let mut shift = bit_len;
        while shift > 0 {
            shift -= 1;
            let bit = ((code >> shift) & 1) as usize;
            if shift == 0 {
                assert!(children[cur][bit] == 0, "duplicate Huffman prefix");
                children[cur][bit] = 0x100 + (sym as u16);
            } else {
                if children[cur][bit] == 0 {
                    assert!(next_node < 256, "unexpected internal node overflow");
                    children[cur][bit] = next_node as u16;
                    next_node += 1;
                }
                let child = children[cur][bit];
                assert!(child < 0x100, "Huffman prefix collision");
                cur = child as usize;
            }
        }
        sym += 1;
    }
    assert!(
        next_node == 256,
        "Huffman tree must have 256 internal nodes"
    );

    // Valid terminal states: root (0 padding bits) and depths 1..=7 along the
    // all-ones EOS prefix spine (RFC 7541 §5.2).
    let mut valid_terminal = [false; 256];
    valid_terminal[0] = true;
    let mut eos_node = 0usize;
    let mut depth = 0usize;
    while depth < 7 {
        let next = children[eos_node][1];
        assert!(next < 0x100, "unexpected short EOS prefix leaf");
        eos_node = next as usize;
        valid_terminal[eos_node] = true;
        depth += 1;
    }

    let empty = DecodeEntry {
        next_state: 0,
        sym: 0,
        flags: 0,
    };
    let mut table = [[empty; 16]; 256];

    let mut state = 0usize;
    while state < 256 {
        let mut nibble = 0usize;
        while nibble < 16 {
            let mut cur = state;
            let mut flags = 0u8;
            let mut emitted_sym = 0u8;

            let mut bit_pos = 4usize;
            while bit_pos > 0 {
                bit_pos -= 1;
                let bit = (nibble >> bit_pos) & 1;
                let next = children[cur][bit];
                if next >= 0x100 {
                    let leaf_sym = next - 0x100;
                    if leaf_sym == 256 {
                        flags = FLAG_FAIL;
                        cur = 0;
                        break;
                    }
                    assert!(
                        (flags & FLAG_EMIT) == 0,
                        "nibble cannot emit more than one symbol"
                    );
                    flags |= FLAG_EMIT;
                    emitted_sym = leaf_sym as u8;
                    cur = 0;
                } else {
                    cur = next as usize;
                }
            }

            if (flags & FLAG_FAIL) == 0 && valid_terminal[cur] {
                flags |= FLAG_ACCEPTED;
            }

            table[state][nibble] = DecodeEntry {
                next_state: cur as u8,
                sym: emitted_sym,
                flags,
            };
            nibble += 1;
        }
        state += 1;
    }

    table
}

const HUFFMAN_DECODE_TABLE: [[DecodeEntry; 16]; 256] = build_huffman_decode_table();

/// Returns the exact byte length of `input` when encoded with the RFC 7541
/// Appendix B Huffman code.
#[inline]
pub fn encoded_len(input: &[u8]) -> usize {
    let mut bits: usize = 0;
    for &b in input {
        bits += HUFFMAN_ENCODE_TABLE[b as usize].1 as usize;
    }
    bits.div_ceil(8)
}

/// Appends the RFC 7541 §5.2 / Appendix B Huffman encoding of `input` to `dst`.
pub fn encode(input: &[u8], dst: &mut Vec<u8>) {
    if input.is_empty() {
        return;
    }
    dst.reserve(input.len());
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;

    for &b in input {
        let (code, len) = HUFFMAN_ENCODE_TABLE[b as usize];
        let len_u32 = len as u32;
        acc = (acc << len_u32) | (code as u64);
        bits += len_u32;
        while bits >= 8 {
            bits -= 8;
            dst.push((acc >> bits) as u8);
        }
    }

    if bits > 0 {
        let pad_bits = 8 - bits;
        let pad_mask = (1u8 << pad_bits) - 1;
        dst.push(((acc as u8) << pad_bits) | pad_mask);
    }
}

/// Decodes an RFC 7541 §5.2 Huffman-encoded byte slice into `out`.
///
/// Strictly rejects:
/// - EOS symbol (`256`) anywhere in the stream
/// - Padding longer than 7 bits
/// - Any `0` bit in trailing padding
pub fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), HuffmanError> {
    decode_bounded(input, usize::MAX, out)
}

/// Bounded Huffman decode that fails immediately with [`HuffmanError::TooLong`]
/// if the decoded output would exceed `max_out_len` bytes.
pub fn decode_bounded(
    input: &[u8],
    max_out_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), HuffmanError> {
    // Even in the worst case (30-bit symbols), every 4 bytes yields at least 1 byte;
    // cap pre-reservation to avoid attacker-controlled allocations.
    let est = input
        .len()
        .saturating_add(input.len() >> 1)
        .min(max_out_len)
        .min(4096);
    out.reserve(est);

    let start_len = out.len();
    let mut state: usize = 0;
    let mut accepted = true;

    for &byte in input {
        let hi = HUFFMAN_DECODE_TABLE[state][(byte >> 4) as usize];
        if (hi.flags & FLAG_FAIL) != 0 {
            return Err(HuffmanError::Invalid);
        }
        if (hi.flags & FLAG_EMIT) != 0 {
            if out.len() - start_len >= max_out_len {
                return Err(HuffmanError::TooLong);
            }
            out.push(hi.sym);
        }
        state = hi.next_state as usize;

        let lo = HUFFMAN_DECODE_TABLE[state][(byte & 0x0f) as usize];
        if (lo.flags & FLAG_FAIL) != 0 {
            return Err(HuffmanError::Invalid);
        }
        if (lo.flags & FLAG_EMIT) != 0 {
            if out.len() - start_len >= max_out_len {
                return Err(HuffmanError::TooLong);
            }
            out.push(lo.sym);
        }
        state = lo.next_state as usize;
        accepted = (lo.flags & FLAG_ACCEPTED) != 0;
    }

    if !accepted {
        return Err(HuffmanError::Invalid);
    }

    Ok(())
}
