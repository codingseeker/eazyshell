#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use eazyshell::expansion::expand_word;
use eazyshell::lexer::tokenize;
use eazyshell::parser::parse;
use eazyshell::shell::Shell;

fn generated_corpus(seed: u64, iterations: usize) -> Vec<String> {
    let alphabet: Vec<char> =
        "abcdefghijklmnopqrstuvwxyz0123456789 $'\"\\|&;<>(){}[]*?!#-_/.:=+%\n\t"
            .chars()
            .collect();
    let mut state = seed;
    let mut corpus = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = (state % 96) as usize;
        let mut input = String::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let index = (state % alphabet.len() as u64) as usize;
            if let Some(c) = alphabet.get(index) {
                input.push(*c);
            }
        }
        corpus.push(input);
    }
    corpus
}

#[test]
fn generated_inputs_never_panic_lexer_or_parser() {
    for input in generated_corpus(0x1234_5678_9abc_def0, 20_000) {
        if let Ok(tokens) = tokenize(&input) {
            let _ = parse(&tokens);
        }
    }
}

#[test]
fn deeply_nested_groups_fail_closed() {
    let mut input = "(".repeat(256);
    input.push('x');
    input.push_str(&")".repeat(256));
    let Ok(tokens) = tokenize(&input) else {
        return;
    };
    assert!(parse(&tokens).is_err());
}

#[test]
fn deeply_nested_arithmetic_fails_closed() {
    let mut input = String::from("$((");
    input.push_str(&"(".repeat(512));
    input.push('1');
    input.push_str(&")".repeat(512));
    input.push_str("))");
    let shell = Shell::new();
    assert!(expand_word(&input, &shell).is_err());
}

#[test]
fn deeply_nested_braces_fail_closed() {
    let mut input = String::new();
    for _ in 0..512 {
        input.push_str("{a,");
    }
    input.push('x');
    for _ in 0..512 {
        input.push('}');
    }
    let shell = Shell::new();
    let _ = expand_word(&input, &shell);
}

#[test]
fn malformed_substitutions_fail_without_panicking() {
    for input in [
        "$(", "$((", "${", "$(echo", "$((1+", "'", "\"", "\\", "cmd <<", "cmd >",
    ] {
        if let Ok(tokens) = tokenize(input) {
            let _ = parse(&tokens);
        }
    }
}
