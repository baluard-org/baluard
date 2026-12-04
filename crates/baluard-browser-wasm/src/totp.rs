use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::ZeroizeOnDrop;

#[derive(Clone, ZeroizeOnDrop)]
pub struct TotpParams {
    pub secret: Vec<u8>,
    pub algorithm: TotpAlgorithm,
    pub period: u64,
    pub digits: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, zeroize::Zeroize, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

pub fn parse_totp(input: &str) -> Result<TotpParams, String> {
    let trimmed = input.trim();
    if trimmed.starts_with("otpauth://totp/") {
        let query = trimmed.split('?').nth(1).ok_or("missing query string")?;
        let mut secret = None;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits = 6u32;
        let mut period = 30u64;

        for pair in query.split('&') {
            let mut kv = pair.splitn(2, '=');
            let key = kv.next().unwrap_or("");
            let value = kv.next().unwrap_or("");
            match key {
                "secret" => secret = Some(decode_base32(value)?),
                "algorithm" => {
                    algorithm = match value.to_uppercase().as_str() {
                        "SHA1" => TotpAlgorithm::Sha1,
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        other => return Err(format!("unknown TOTP algorithm: {other}")),
                    };
                }
                "digits" => {
                    let d = value.parse::<u32>().map_err(|e| format!("digits: {e}"))?;
                    if d != 6 && d != 8 {
                        return Err(format!("digits must be 6 or 8, got {d}"));
                    }
                    digits = d;
                }
                "period" => {
                    let p = value.parse::<u64>().map_err(|e| format!("period: {e}"))?;
                    if p == 0 {
                        return Err("period must be > 0".into());
                    }
                    period = p;
                }
                _ => {}
            }
        }
        Ok(TotpParams {
            secret: secret.ok_or("missing secret parameter")?,
            algorithm,
            period,
            digits,
        })
    } else if trimmed.starts_with("otpauth://") {
        Err("only otpauth://totp/ is supported".into())
    } else {
        Ok(TotpParams {
            secret: decode_base32(trimmed)?,
            algorithm: TotpAlgorithm::Sha1,
            period: 30,
            digits: 6,
        })
    }
}

pub fn generate_totp_at(params: &TotpParams, now_secs: u64) -> (String, u64, u64) {
    let counter = now_secs / params.period;
    let expires_at = (counter + 1) * params.period;
    let code = compute_totp(&params.secret, counter, params.algorithm, params.digits);
    (code, params.period, expires_at)
}

fn compute_totp(secret: &[u8], counter: u64, algorithm: TotpAlgorithm, digits: u32) -> String {
    let counter_bytes = counter.to_be_bytes();
    let hmac_result = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC key");
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC key");
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret).expect("HMAC key");
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };
    let offset = (hmac_result.last().expect("non-empty digest") & 0x0F) as usize;
    let binary = ((hmac_result[offset] as u32 & 0x7F) << 24)
        | ((hmac_result[offset + 1] as u32) << 16)
        | ((hmac_result[offset + 2] as u32) << 8)
        | (hmac_result[offset + 3] as u32);
    let otp = binary % 10u32.pow(digits);
    format!("{otp:0>width$}", width = digits as usize)
}

fn decode_base32(input: &str) -> Result<Vec<u8>, String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let clean: String = input
        .to_uppercase()
        .chars()
        .filter(|c| *c != '=' && *c != ' ')
        .collect();
    if clean.is_empty() {
        return Err("empty base32 secret".into());
    }
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for ch in clean.bytes() {
        let val = ALPHABET
            .iter()
            .position(|&b| b == ch)
            .ok_or_else(|| format!("invalid base32 char: {}", ch as char))?
            as u32;
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Ok(out)
}
