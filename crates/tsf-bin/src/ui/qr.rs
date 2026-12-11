//! Zero-dependency pure-Rust ISO/IEC 18004 QR Code encoder (Byte mode, EC Level L,
//! Versions 1..=10 up to 271 UTF-8/ASCII bytes) and Unicode half-block terminal renderer
//! for `tsf console pair --qr` Operator console pairing (`#56`, ADR-0014).

use thiserror::Error;

/// Errors returned when encoding a payload into a QR Code matrix.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum QrError {
    #[error("QR payload cannot be empty")]
    EmptyPayload,

    #[error("QR payload length ({len} bytes) exceeds Version 10-L capacity (271 bytes)")]
    PayloadTooLarge { len: usize },
}

/// Square boolean QR symbol matrix (`true` = dark module, `false` = light module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub size: usize,
    modules: Vec<bool>,
}

impl QrMatrix {
    /// Return `true` when `(row, col)` is a dark QR module (`0 <= row, col < self.size`).
    pub fn is_dark(&self, row: usize, col: usize) -> bool {
        if row >= self.size || col >= self.size {
            return false;
        }
        self.modules[row * self.size + col]
    }
}

struct VersionSpec {
    version: u8,
    total_data_codewords: usize,
    ec_codewords_per_block: usize,
    group1_blocks: usize,
    group1_data_codewords: usize,
    group2_blocks: usize,
    group2_data_codewords: usize,
    alignment_centers: &'static [usize],
    version_info_bits: u32,
}

// ISO/IEC 18004 Table 7 & Table 9 (Error Correction Level L, Versions 1..=10).
const VERSION_SPECS_L: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        total_data_codewords: 19,
        ec_codewords_per_block: 7,
        group1_blocks: 1,
        group1_data_codewords: 19,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[],
        version_info_bits: 0,
    },
    VersionSpec {
        version: 2,
        total_data_codewords: 34,
        ec_codewords_per_block: 10,
        group1_blocks: 1,
        group1_data_codewords: 34,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[6, 18],
        version_info_bits: 0,
    },
    VersionSpec {
        version: 3,
        total_data_codewords: 55,
        ec_codewords_per_block: 15,
        group1_blocks: 1,
        group1_data_codewords: 55,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[6, 22],
        version_info_bits: 0,
    },
    VersionSpec {
        version: 4,
        total_data_codewords: 80,
        ec_codewords_per_block: 20,
        group1_blocks: 1,
        group1_data_codewords: 80,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[6, 26],
        version_info_bits: 0,
    },
    VersionSpec {
        version: 5,
        total_data_codewords: 108,
        ec_codewords_per_block: 26,
        group1_blocks: 1,
        group1_data_codewords: 108,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[6, 30],
        version_info_bits: 0,
    },
    VersionSpec {
        version: 6,
        total_data_codewords: 136,
        ec_codewords_per_block: 18,
        group1_blocks: 2,
        group1_data_codewords: 68,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[6, 34],
        version_info_bits: 0,
    },
    VersionSpec {
        version: 7,
        total_data_codewords: 156,
        ec_codewords_per_block: 20,
        group1_blocks: 2,
        group1_data_codewords: 78,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[6, 22, 38],
        version_info_bits: 0x07C94,
    },
    VersionSpec {
        version: 8,
        total_data_codewords: 194,
        ec_codewords_per_block: 24,
        group1_blocks: 2,
        group1_data_codewords: 97,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[6, 24, 42],
        version_info_bits: 0x085BC,
    },
    VersionSpec {
        version: 9,
        total_data_codewords: 232,
        ec_codewords_per_block: 30,
        group1_blocks: 2,
        group1_data_codewords: 116,
        group2_blocks: 0,
        group2_data_codewords: 0,
        alignment_centers: &[6, 26, 46],
        version_info_bits: 0x09A99,
    },
    VersionSpec {
        version: 10,
        total_data_codewords: 274,
        ec_codewords_per_block: 18,
        group1_blocks: 2,
        group1_data_codewords: 68,
        group2_blocks: 2,
        group2_data_codewords: 69,
        alignment_centers: &[6, 28, 50],
        version_info_bits: 0x0A4D3,
    },
];

/// Encode `payload` into an ISO/IEC 18004 QR Code matrix (Byte mode, EC Level L).
pub fn encode_qr_matrix(payload: &str) -> Result<QrMatrix, QrError> {
    let bytes = payload.as_bytes();
    if bytes.is_empty() {
        return Err(QrError::EmptyPayload);
    }

    let spec = VERSION_SPECS_L
        .iter()
        .find(|s| {
            let overhead_bits = if s.version <= 9 { 4 + 8 } else { 4 + 16 };
            bytes.len() * 8 + overhead_bits <= s.total_data_codewords * 8
        })
        .ok_or(QrError::PayloadTooLarge { len: bytes.len() })?;

    let data_codewords = encode_byte_mode_codewords(bytes, spec);
    let interleaved = compute_and_interleave_rs(&data_codewords, spec);

    let size = 4 * usize::from(spec.version) + 17;
    let mut base_modules = vec![false; size * size];
    let mut is_function = vec![false; size * size];

    place_function_patterns(spec, size, &mut base_modules, &mut is_function);
    place_data_bits(&interleaved, size, &mut base_modules, &is_function);

    // Evaluate all 8 ISO/IEC 18004 mask patterns and pick the lowest-penalty matrix.
    let mut best_modules = base_modules.clone();
    let mut best_penalty = u32::MAX;
    for mask_id in 0u8..8 {
        let mut candidate = base_modules.clone();
        apply_mask(mask_id, size, &mut candidate, &is_function);
        write_format_bits(mask_id, size, &mut candidate);
        let penalty = compute_penalty(&candidate, size);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_modules = candidate;
        }
    }

    Ok(QrMatrix {
        version: spec.version,
        size,
        modules: best_modules,
    })
}

/// Render a [`QrMatrix`] as a compact, scannable Unicode half-block string with a 4-module quiet zone.
pub fn render_qr_unicode(matrix: &QrMatrix) -> String {
    const QUIET: usize = 4;
    let total = matrix.size + QUIET * 2;
    let module_at = |r: usize, c: usize| -> bool {
        if r < QUIET || c < QUIET {
            return false;
        }
        let mr = r - QUIET;
        let mc = c - QUIET;
        if mr >= matrix.size || mc >= matrix.size {
            return false;
        }
        matrix.is_dark(mr, mc)
    };

    let mut out = String::new();
    let mut row = 0;
    while row < total {
        for col in 0..total {
            let top_dark = module_at(row, col);
            let bot_dark = if row + 1 < total {
                module_at(row + 1, col)
            } else {
                false
            };
            // Render light modules as solid foreground blocks (`█`) and dark modules as background spaces (` `)
            // so dark-background macOS terminals preserve a true light quiet zone around the dark finder rings!
            let ch = match (top_dark, bot_dark) {
                (true, true) => ' ',
                (true, false) => '▄',
                (false, true) => '▀',
                (false, false) => '█',
            };
            out.push(ch);
        }
        out.push('\n');
        row += 2;
    }
    out
}

fn encode_byte_mode_codewords(bytes: &[u8], spec: &VersionSpec) -> Vec<u8> {
    let total_bits = spec.total_data_codewords * 8;
    let mut bits = Vec::with_capacity(total_bits);

    // Byte mode indicator = 0100
    push_bits(&mut bits, 0b0100, 4);
    let count_bits = if spec.version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, bytes.len() as u32, count_bits);

    for &b in bytes {
        push_bits(&mut bits, u32::from(b), 8);
    }

    let term = (total_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, term);

    while bits.len() % 8 != 0 {
        bits.push(false);
    }

    let mut codewords = Vec::with_capacity(spec.total_data_codewords);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        codewords.push(byte);
    }

    let pads = [0xECu8, 0x11u8];
    let mut pad_idx = 0;
    while codewords.len() < spec.total_data_codewords {
        codewords.push(pads[pad_idx % 2]);
        pad_idx += 1;
    }
    codewords
}

fn push_bits(bits: &mut Vec<bool>, val: u32, width: usize) {
    for shift in (0..width).rev() {
        bits.push(((val >> shift) & 1) != 0);
    }
}

fn compute_and_interleave_rs(data: &[u8], spec: &VersionSpec) -> Vec<u8> {
    let gf = Gf256Tables::new();
    let gen_poly = gf.generator_poly(spec.ec_codewords_per_block);

    let mut data_blocks: Vec<&[u8]> = Vec::new();
    let mut ec_blocks: Vec<Vec<u8>> = Vec::new();
    let mut offset = 0;

    for _ in 0..spec.group1_blocks {
        let slice = &data[offset..offset + spec.group1_data_codewords];
        offset += spec.group1_data_codewords;
        ec_blocks.push(gf.reed_solomon_remainder(slice, &gen_poly, spec.ec_codewords_per_block));
        data_blocks.push(slice);
    }
    for _ in 0..spec.group2_blocks {
        let slice = &data[offset..offset + spec.group2_data_codewords];
        offset += spec.group2_data_codewords;
        ec_blocks.push(gf.reed_solomon_remainder(slice, &gen_poly, spec.ec_codewords_per_block));
        data_blocks.push(slice);
    }

    let max_data_len = data_blocks.iter().map(|b| b.len()).max().unwrap_or(0);
    let mut out =
        Vec::with_capacity(spec.total_data_codewords + data_blocks.len() * spec.ec_codewords_per_block);

    for col in 0..max_data_len {
        for blk in &data_blocks {
            if col < blk.len() {
                out.push(blk[col]);
            }
        }
    }
    for col in 0..spec.ec_codewords_per_block {
        for blk in &ec_blocks {
            out.push(blk[col]);
        }
    }
    out
}

struct Gf256Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256Tables {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u16;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        let idx = usize::from(self.log[usize::from(a)]) + usize::from(self.log[usize::from(b)]);
        self.exp[idx]
    }

    fn generator_poly(&self, degree: usize) -> Vec<u8> {
        let mut poly = vec![1u8];
        for i in 0..degree {
            let root = self.exp[i];
            let mut next = vec![0u8; poly.len() + 1];
            for (j, &coeff) in poly.iter().enumerate() {
                next[j] ^= coeff;
                next[j + 1] ^= self.mul(coeff, root);
            }
            poly = next;
        }
        poly
    }

    fn reed_solomon_remainder(&self, data: &[u8], gen_poly: &[u8], degree: usize) -> Vec<u8> {
        let mut rem = vec![0u8; degree];
        for &byte in data {
            let factor = byte ^ rem[0];
            rem.copy_within(1.., 0);
            rem[degree - 1] = 0;
            for j in 0..degree {
                rem[j] ^= self.mul(gen_poly[j + 1], factor);
            }
        }
        rem
    }
}

fn set_fn_module(
    row: usize,
    col: usize,
    dark: bool,
    size: usize,
    modules: &mut [bool],
    is_fn: &mut [bool],
) {
    let idx = row * size + col;
    modules[idx] = dark;
    is_fn[idx] = true;
}

fn place_function_patterns(
    spec: &VersionSpec,
    size: usize,
    modules: &mut [bool],
    is_fn: &mut [bool],
) {
    // Three 7x7 finder patterns + 1-module white separators
    for (top_r, top_c) in [(0isize, 0isize), (0, (size - 7) as isize), ((size - 7) as isize, 0)] {
        for dr in -1isize..=7 {
            for dc in -1isize..=7 {
                let r = top_r + dr;
                let c = top_c + dc;
                if r < 0 || c < 0 || r >= size as isize || c >= size as isize {
                    continue;
                }
                let in_outer = (0..=6).contains(&dr) && (0..=6).contains(&dc);
                let on_border = dr == 0 || dr == 6 || dc == 0 || dc == 6;
                let in_core = (2..=4).contains(&dr) && (2..=4).contains(&dc);
                let dark = in_outer && (on_border || in_core);
                set_fn_module(r as usize, c as usize, dark, size, modules, is_fn);
            }
        }
    }

    // 5x5 alignment patterns (skipping the 3 finder corners)
    let centers = spec.alignment_centers;
    for (ri, &cr) in centers.iter().enumerate() {
        for (ci, &cc) in centers.iter().enumerate() {
            let last = centers.len().saturating_sub(1);
            let overlaps_finder = (ri == 0 && ci == 0)
                || (ri == 0 && ci == last)
                || (ri == last && ci == 0);
            if overlaps_finder {
                continue;
            }
            for dr in -2isize..=2 {
                for dc in -2isize..=2 {
                    let r = (cr as isize + dr) as usize;
                    let c = (cc as isize + dc) as usize;
                    let dist = dr.abs().max(dc.abs());
                    set_fn_module(r, c, dist != 1, size, modules, is_fn);
                }
            }
        }
    }

    // Timing patterns (row 6 and col 6)
    for i in 8..(size - 8) {
        let dark = (i % 2) == 0;
        if !is_fn[6 * size + i] {
            set_fn_module(6, i, dark, size, modules, is_fn);
        }
        if !is_fn[i * size + 6] {
            set_fn_module(i, 6, dark, size, modules, is_fn);
        }
    }

    // Always-dark module
    set_fn_module(size - 8, 8, true, size, modules, is_fn);

    // Reserve 15-bit format info regions
    for c in 0..=8 {
        if c != 6 {
            is_fn[8 * size + c] = true;
        }
    }
    for r in 0..=8 {
        if r != 6 {
            is_fn[r * size + 8] = true;
        }
    }
    for r in (size - 7)..size {
        is_fn[r * size + 8] = true;
    }
    for c in (size - 8)..size {
        is_fn[8 * size + c] = true;
    }

    // 18-bit version info blocks for Version >= 7
    if spec.version >= 7 {
        for i in 0..18usize {
            let dark = ((spec.version_info_bits >> i) & 1) != 0;
            let a = i / 3;
            let b = (i % 3) + (size - 11);
            set_fn_module(a, b, dark, size, modules, is_fn);
            set_fn_module(b, a, dark, size, modules, is_fn);
        }
    }
}

fn place_data_bits(codewords: &[u8], size: usize, modules: &mut [bool], is_fn: &[bool]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut col = size as isize - 1;

    while col > 0 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..size {
            let row = if upward { size - 1 - step } else { step };
            for dx in [0isize, -1isize] {
                let c = (col + dx) as usize;
                let idx = row * size + c;
                if !is_fn[idx] {
                    let dark = if bit_idx < total_bits {
                        let byte = codewords[bit_idx / 8];
                        let shift = 7 - (bit_idx % 8);
                        ((byte >> shift) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        col -= 2;
    }
}

fn apply_mask(mask_id: u8, size: usize, modules: &mut [bool], is_fn: &[bool]) {
    for r in 0..size {
        for c in 0..size {
            let idx = r * size + c;
            if is_fn[idx] {
                continue;
            }
            let invert = match mask_id {
                0 => (r + c) % 2 == 0,
                1 => r % 2 == 0,
                2 => c % 3 == 0,
                3 => (r + c) % 3 == 0,
                4 => ((r / 2) + (c / 3)) % 2 == 0,
                5 => (r * c) % 2 + (r * c) % 3 == 0,
                6 => ((r * c) % 2 + (r * c) % 3) % 2 == 0,
                _ => ((r + c) % 2 + (r * c) % 3) % 2 == 0,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn write_format_bits(mask_id: u8, size: usize, modules: &mut [bool]) {
    // EC Level L indicator = 0b01
    let data5 = (0b01u16 << 3) | u16::from(mask_id & 0x07);
    let mut rem = data5 << 10;
    for bit in (10..15).rev() {
        if ((rem >> bit) & 1) != 0 {
            rem ^= 0x537u16 << (bit - 10);
        }
    }
    let format_bits = ((data5 << 10) | rem) ^ 0x5412u16;
    let bit = |i: u8| -> bool { ((format_bits >> i) & 1) != 0 };

    // Copy 1 around top-left finder (bit 14 = MSB .. bit 0 = LSB per ISO/IEC 18004 Fig 25)
    for c in 0..=5 {
        modules[8 * size + c] = bit(14 - c as u8);
    }
    modules[8 * size + 7] = bit(8);
    modules[8 * size + 8] = bit(7);
    modules[7 * size + 8] = bit(6);
    for r in 0..=5 {
        modules[r * size + 8] = bit(r as u8);
    }

    // Copy 2 across bottom-left vertical & top-right horizontal
    for k in 0..7usize {
        modules[(size - 1 - k) * size + 8] = bit(14 - k as u8);
    }
    for k in 0..8usize {
        modules[8 * size + (size - 8 + k)] = bit(7 - k as u8);
    }
}

fn compute_penalty(modules: &[bool], size: usize) -> u32 {
    let mut score = 0u32;

    // Rule 1: runs of >= 5 same-colored modules in rows and columns
    for r in 0..size {
        let mut run_len = 1usize;
        for c in 1..size {
            if modules[r * size + c] == modules[r * size + c - 1] {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += 3 + (run_len - 5) as u32;
                }
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += 3 + (run_len - 5) as u32;
        }
    }
    for c in 0..size {
        let mut run_len = 1usize;
        for r in 1..size {
            if modules[r * size + c] == modules[(r - 1) * size + c] {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += 3 + (run_len - 5) as u32;
                }
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += 3 + (run_len - 5) as u32;
        }
    }

    // Rule 2: 2x2 blocks of identical color
    for r in 0..(size - 1) {
        for c in 0..(size - 1) {
            let v = modules[r * size + c];
            if modules[r * size + c + 1] == v
                && modules[(r + 1) * size + c] == v
                && modules[(r + 1) * size + c + 1] == v
            {
                score += 3;
            }
        }
    }

    // Rule 4: dark-to-light balance deviation from 50%
    let dark_cnt = modules.iter().filter(|&&b| b).count();
    let total = size * size;
    let pct = (dark_cnt * 100) / total;
    let dev = pct.abs_diff(50) / 5;
    score += (dev as u32) * 10;

    score
}
