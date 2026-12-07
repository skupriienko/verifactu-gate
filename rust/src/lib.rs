#![forbid(unsafe_code)]
//! Zero-dependency Rust core for Spain AEAT Veri*factu compliance:
//! - NIF / CIF / NIE check-digit validation
//! - Canonical Alta / Anulacion SHA-256 record hashing (`Huella`)
//! - AEAT `ValidarQR` URL generation

use std::fmt;

const DNI_LETTERS: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";
const CIF_CONTROL_LETTERS: &[u8; 10] = b"JABCDEFGHI";

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Compute SHA-256 digest of `data` and return 64-char uppercase hex string.
pub fn sha256_upper_hex(data: &[u8]) -> String {
    let mut h = SHA256_H0;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08X}"));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NifKind {
    Dni,
    Nie,
    Cif,
    Special,
    Invalid,
}

impl fmt::Display for NifKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NifKind::Dni => write!(f, "DNI"),
            NifKind::Nie => write!(f, "NIE"),
            NifKind::Cif => write!(f, "CIF"),
            NifKind::Special => write!(f, "SPECIAL"),
            NifKind::Invalid => write!(f, "INVALID"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NifCheck {
    pub valid: bool,
    pub kind: NifKind,
    pub normalized: String,
    pub reason: String,
}

pub fn validate_nif(raw: &str) -> NifCheck {
    let norm: String = raw
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    let bytes = norm.as_bytes();
    if bytes.len() != 9 {
        return NifCheck {
            valid: false,
            kind: NifKind::Invalid,
            normalized: norm,
            reason: "NIF/CIF must be exactly 9 characters".to_string(),
        };
    }

    // DNI: 8 digits + 1 letter
    if bytes[..8].iter().all(|b| b.is_ascii_digit()) && bytes[8].is_ascii_alphabetic() {
        let num: usize = norm[..8].parse().unwrap_or(0);
        let expected = DNI_LETTERS[num % 23];
        if bytes[8] == expected {
            return NifCheck {
                valid: true,
                kind: NifKind::Dni,
                normalized: norm,
                reason: "Valid DNI".to_string(),
            };
        }
        return NifCheck {
            valid: false,
            kind: NifKind::Invalid,
            normalized: norm,
            reason: format!("Invalid DNI check letter; expected {}", expected as char),
        };
    }

    // NIE: [XYZ] + 7 digits + 1 letter
    if matches!(bytes[0], b'X' | b'Y' | b'Z')
        && bytes[1..8].iter().all(|b| b.is_ascii_digit())
        && bytes[8].is_ascii_alphabetic()
    {
        let prefix = match bytes[0] {
            b'X' => '0',
            b'Y' => '1',
            b'Z' => '2',
            _ => unreachable!(),
        };
        let mut combined = String::with_capacity(8);
        combined.push(prefix);
        combined.push_str(&norm[1..8]);
        let num: usize = combined.parse().unwrap_or(0);
        let expected = DNI_LETTERS[num % 23];
        if bytes[8] == expected {
            return NifCheck {
                valid: true,
                kind: NifKind::Nie,
                normalized: norm,
                reason: "Valid NIE".to_string(),
            };
        }
        return NifCheck {
            valid: false,
            kind: NifKind::Invalid,
            normalized: norm,
            reason: format!("Invalid NIE check letter; expected {}", expected as char),
        };
    }

    // CIF or Special (K, L, M): 1 letter + 7 digits + 1 control char
    let is_cif = b"ABCDEFGHJNPQRSUVW".contains(&bytes[0]);
    let is_special = b"KLM".contains(&bytes[0]);
    if (is_cif || is_special) && bytes[1..8].iter().all(|b| b.is_ascii_digit()) {
        let mut even_sum = 0u32;
        let mut odd_sum = 0u32;
        for (idx, b) in bytes[1..8].iter().enumerate() {
            let d = (b - b'0') as u32;
            if idx % 2 == 1 {
                even_sum += d;
            } else {
                let prod = d * 2;
                odd_sum += (prod / 10) + (prod % 10);
            }
        }
        let total = even_sum + odd_sum;
        let control_digit = ((10 - (total % 10)) % 10) as usize;
        let expected_digit = b'0' + (control_digit as u8);
        let expected_letter = CIF_CONTROL_LETTERS[control_digit];

        let letter_only = b"KPQSNWR".contains(&bytes[0]);
        let digit_only = b"ABEH".contains(&bytes[0]);
        let ok = if letter_only {
            bytes[8] == expected_letter
        } else if digit_only {
            bytes[8] == expected_digit
        } else {
            bytes[8] == expected_digit || bytes[8] == expected_letter
        };
        let kind = if is_special {
            NifKind::Special
        } else {
            NifKind::Cif
        };
        if ok {
            return NifCheck {
                valid: true,
                kind,
                normalized: norm,
                reason: "Valid CIF/Special NIF".to_string(),
            };
        }
        return NifCheck {
            valid: false,
            kind: NifKind::Invalid,
            normalized: norm,
            reason: format!(
                "Invalid CIF control char; expected {} or {}",
                expected_digit as char, expected_letter as char
            ),
        };
    }

    NifCheck {
        valid: false,
        kind: NifKind::Invalid,
        normalized: norm,
        reason: "Unrecognized Spanish NIF/CIF/NIE format".to_string(),
    }
}

/// Build canonical AEAT Veri*factu RegistroAlta string.
pub fn canonical_alta_payload(
    nif_emisor: &str,
    num_serie: &str,
    fecha_expedicion: &str,
    tipo_factura: &str,
    cuota_total: &str,
    importe_total: &str,
    huella_anterior: &str,
    fecha_hora_gen: &str,
) -> String {
    format!(
        "IDEmisorFactura={}&NumSerieFactura={}&FechaExpedicionFactura={}&TipoFactura={}&CuotaTotal={}&ImporteTotal={}&Huella={}&FechaHoraHusoGenRegistro={}",
        nif_emisor.trim(),
        num_serie.trim(),
        fecha_expedicion.trim(),
        tipo_factura.trim(),
        cuota_total.trim(),
        importe_total.trim(),
        huella_anterior.trim(),
        fecha_hora_gen.trim(),
    )
}

/// Compute uppercase SHA-256 Huella for RegistroAlta.
pub fn compute_alta_hash(
    nif_emisor: &str,
    num_serie: &str,
    fecha_expedicion: &str,
    tipo_factura: &str,
    cuota_total: &str,
    importe_total: &str,
    huella_anterior: &str,
    fecha_hora_gen: &str,
) -> String {
    let payload = canonical_alta_payload(
        nif_emisor,
        num_serie,
        fecha_expedicion,
        tipo_factura,
        cuota_total,
        importe_total,
        huella_anterior,
        fecha_hora_gen,
    );
    sha256_upper_hex(payload.as_bytes())
}

/// Build canonical AEAT Veri*factu RegistroAnulacion string.
pub fn canonical_anulacion_payload(
    nif_emisor: &str,
    num_serie: &str,
    fecha_expedicion: &str,
    huella_anterior: &str,
    fecha_hora_gen: &str,
) -> String {
    format!(
        "IDEmisorFacturaAnulada={}&NumSerieFacturaAnulada={}&FechaExpedicionFacturaAnulada={}&Huella={}&FechaHoraHusoGenRegistro={}",
        nif_emisor.trim(),
        num_serie.trim(),
        fecha_expedicion.trim(),
        huella_anterior.trim(),
        fecha_hora_gen.trim(),
    )
}

/// Compute uppercase SHA-256 Huella for RegistroAnulacion.
pub fn compute_anulacion_hash(
    nif_emisor: &str,
    num_serie: &str,
    fecha_expedicion: &str,
    huella_anterior: &str,
    fecha_hora_gen: &str,
) -> String {
    let payload = canonical_anulacion_payload(
        nif_emisor,
        num_serie,
        fecha_expedicion,
        huella_anterior,
        fecha_hora_gen,
    );
    sha256_upper_hex(payload.as_bytes())
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Build AEAT Veri*factu QR verification URL.
pub fn build_qr_url(
    nif: &str,
    num_serie: &str,
    fecha_expedicion: &str,
    importe_total: &str,
    verifactu: bool,
) -> String {
    let endpoint = if verifactu {
        "ValidarQR"
    } else {
        "ValidarQRNoVerifactu"
    };
    format!(
        "https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/{endpoint}?nif={}&numserie={}&fecha={}&importe={}",
        percent_encode(nif.trim()),
        percent_encode(num_serie.trim()),
        percent_encode(fecha_expedicion.trim()),
        percent_encode(importe_total.trim()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256_upper_hex(b""),
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        );
        assert_eq!(
            sha256_upper_hex(b"abc"),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
    }

    #[test]
    fn test_nif_cif_nie_validation() {
        assert!(validate_nif("12345678Z").valid);
        assert_eq!(validate_nif("12345678Z").kind, NifKind::Dni);
        assert!(!validate_nif("12345678A").valid);

        assert!(validate_nif("X1234567L").valid);
        assert_eq!(validate_nif("X1234567L").kind, NifKind::Nie);

        assert!(validate_nif("B12345674").valid);
        assert_eq!(validate_nif("B12345674").kind, NifKind::Cif);
        assert!(!validate_nif("B12345679").valid);
    }

    #[test]
    fn test_alta_and_anulacion_hash() {
        let h1 = compute_alta_hash(
            "B12345674",
            "FAC-2026-0001",
            "07-12-2026",
            "F1",
            "21.00",
            "121.00",
            "",
            "2026-12-07T14:30:00+01:00",
        );
        assert_eq!(h1.len(), 64);
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));

        let h2 = compute_anulacion_hash(
            "B12345674",
            "FAC-2026-0001",
            "07-12-2026",
            &h1,
            "2026-12-07T15:00:00+01:00",
        );
        assert_eq!(h2.len(), 64);
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_build_qr_url() {
        let url = build_qr_url("B12345674", "FAC/2026/1", "07-12-2026", "121.00", true);
        assert_eq!(
            url,
            "https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?nif=B12345674&numserie=FAC%2F2026%2F1&fecha=07-12-2026&importe=121.00"
        );
    }
}
