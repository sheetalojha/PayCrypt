// payfren_email_transaction_circuit.rs
// Circuit for PayFren: verifies an email command `send <z> DOT: <callSign>!`
// and outputs public signals: sha256(from_email), sha256(to_email), z (u128), nonce (u128).
// Assumptions / notes:
// - The command is matched anywhere in the email body, case-insensitive.
// - `z` is expected to be a decimal integer (\n digits).\n- `callSign` is interpreted as either a decimal number or a hex number starting with "0x". If parsing fails, nonce will be 0 and circuit still produces the hashes.
// - The verifier contract should expect: (bytes32 from_hash, bytes32 to_hash, uint256 z, uint256 nonce).
// - This file uses sp1_zkvm::io::{commit, commit_slice, read, read_vec} for inputs/outputs.

#![no_main]

use sha2::{Digest, Sha256};
use sp1_zkvm::io::{commit, commit_slice, read, read_vec};
use regex::Regex;

sp1_zkvm::entrypoint!(main);

pub fn main() {
    // Inputs (provided by the prover environment):
    //  - raw_email: Vec<u8>  (the entire raw email bytes)
    //  - public_key_type: String (optional, for DKIM verification if used)
    //  - public_key_vec: Vec<u8> (optional, for DKIM verification if used)
    
    let raw_email = read_vec();
    let _public_key_type = read::<String>();
    let _public_key_vec = read_vec();

    // Convert raw email to string for regex parsing
    let email_str = String::from_utf8(raw_email.clone()).unwrap_or_default();

    // Extract From and To headers (simple, robust regex-based extraction)
    let re_from = Regex::new(r"(?mi)^From:\s*(.+)").unwrap();
    let re_to = Regex::new(r"(?mi)^To:\s*(.+)").unwrap();

    let from_raw = re_from
        .captures(&email_str)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .unwrap_or_else(|| "".to_string());

    let to_raw = re_to
        .captures(&email_str)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .unwrap_or_else(|| "".to_string());

    // Canonicalize: lowercase + trim
    let from_canonical = from_raw.to_lowercase();
    let to_canonical = to_raw.to_lowercase();

    // Hash the canonical emails with SHA256 (32 bytes)
    let mut hasher = Sha256::new();
    hasher.update(from_canonical.as_bytes());
    let from_hash = hasher.finalize_reset();

    hasher.update(to_canonical.as_bytes());
    let to_hash = hasher.finalize();

    // Commit the hashes (public outputs expected by on-chain verifier)
    commit_slice(&from_hash);
    commit_slice(&to_hash);

    // Parse command in the email body: look for `send <z> DOT: <callSign>!`
    // case-insensitive and allow whitespace flexibility
    let re_cmd = Regex::new(r"(?i)send\s+(\d+)\s+DOT:\s*([A-Za-z0-9xX]+)!").unwrap();

    // default values
    let mut z_val: u128 = 0;
    let mut nonce_val: u128 = 0;

    if let Some(caps) = re_cmd.captures(&email_str) {
        // parse z (decimal)
        if let Some(z_match) = caps.get(1) {
            let z_str = z_match.as_str();
            // best-effort parse decimal to u128
            if let Ok(n) = z_str.parse::<u128>() {
                z_val = n;
            }
        }

        // parse callSign as nonce: allow decimal or hex (0x...)
        if let Some(call_match) = caps.get(2) {
            let call_str = call_match.as_str();
            // hex
            if call_str.starts_with("0x") || call_str.starts_with("0X") {
                let hex = &call_str[2..];
                if let Ok(n) = u128::from_str_radix(hex, 16) {
                    nonce_val = n;
                }
            } else {
                // decimal
                if let Ok(n) = call_str.parse::<u128>() {
                    nonce_val = n;
                }
            }
        }
    }

    // Commit numeric public outputs (z and nonce). These will be visible to the verifier.
    commit(&z_val);
    commit(&nonce_val);

    // Optional: commit a boolean indicating whether the command regex matched
    let matched = (z_val != 0) || (nonce_val != 0);
    commit(&matched);
}
