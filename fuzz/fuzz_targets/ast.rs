#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limit = data.len().min(128);
    let Some(input) = data.get(..limit) else {
        return;
    };
    let mut unstructured = Unstructured::new(input);
    if let Ok(node) = eazyshell::ast::AstNode::arbitrary(&mut unstructured) {
        std::hint::black_box(&node);
    }
});
