#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limit = data.len().min(4096);
    let Some(input) = data.get(..limit) else {
        return;
    };
    let mut unstructured = Unstructured::new(input);
    if let Ok(tokens) = Vec::<vaultsh::token::Token>::arbitrary(&mut unstructured) {
        let _ = vaultsh::parser::parse(&tokens);
    }
});
