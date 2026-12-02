use crate::error::ShellError;
use crate::token::{Token, TokenType};

const INIT_TOKEN_CAP: usize = 32;
const MAX_SCAN_DEPTH: usize = 256;

fn is_operator_char(c: char) -> bool {
    matches!(c, '|' | '&' | ';' | '<' | '>' | '(' | ')')
}

fn word_continues_at(src: &[char], idx: usize) -> bool {
    let Some(&c) = src.get(idx) else {
        return false;
    };
    !(c == ' ' || c == '\t' || is_operator_char(c))
}

fn is_identifier_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_identifier_cont(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn slice_text(src: &[char], start: usize, end: usize) -> Option<String> {
    src.get(start..end).map(|items| items.iter().collect())
}

fn read_variable_name(src: &[char], start: usize) -> Option<(String, usize)> {
    let c = src.get(start).copied()?;
    if c.is_ascii_digit() {
        return Some((c.to_string(), start + 1));
    }
    if is_identifier_start(c) {
        let mut end = start + 1;
        while src.get(end).is_some_and(|ch| is_identifier_cont(*ch)) {
            end += 1;
        }
        return Some((slice_text(src, start, end)?, end));
    }
    if matches!(c, '?' | '$' | '!' | '*' | '@') {
        return Some((c.to_string(), start + 1));
    }
    None
}

fn read_braced_variable(src: &[char], start: usize) -> Result<(String, usize), ShellError> {
    let mut depth = 1usize;
    let mut i = start;
    while let Some(&c) = src.get(i) {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let text = slice_text(src, start, i)
                        .ok_or_else(|| ShellError::lex("unclosed ${", start + 1))?;
                    return Ok((text, i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(ShellError::lex("unclosed ${", start + 1))
}

pub(crate) fn scan_arith_end(src: &[char], start: usize) -> Option<usize> {
    scan_arith_end_depth(src, start, MAX_SCAN_DEPTH)
}

fn scan_arith_end_depth(src: &[char], start: usize, depth_limit: usize) -> Option<usize> {
    if depth_limit == 0 {
        return None;
    }
    let mut paren_depth = 1usize;
    let mut i = start;
    while let Some(&ch) = src.get(i) {
        if ch == '$' && src.get(i + 1) == Some(&'(') {
            if src.get(i + 2) == Some(&'(') {
                let close = scan_arith_end_depth(src, i + 3, depth_limit - 1)?;
                i = close + 1;
                continue;
            }
            let close = scan_cmd_sub_end_depth(src, i + 2, depth_limit - 1)?;
            i = close + 1;
            continue;
        }
        match ch {
            '(' => paren_depth += 1,
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                if paren_depth == 0 {
                    if src.get(i + 1) == Some(&')') {
                        return Some(i + 1);
                    }
                    return None;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(crate) fn scan_cmd_sub_end(src: &[char], start: usize) -> Option<usize> {
    scan_cmd_sub_end_depth(src, start, MAX_SCAN_DEPTH)
}

fn scan_cmd_sub_end_depth(src: &[char], start: usize, depth_limit: usize) -> Option<usize> {
    if depth_limit == 0 {
        return None;
    }
    let mut depth = 1usize;
    let mut in_squote = false;
    let mut in_dquote = false;
    let mut escaped = false;
    let mut i = start;
    while let Some(&ch) = src.get(i) {
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && !in_squote {
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '\'' && !in_dquote {
            in_squote = !in_squote;
            i += 1;
            continue;
        }
        if ch == '"' && !in_squote {
            in_dquote = !in_dquote;
            i += 1;
            continue;
        }
        if !in_squote && ch == '$' && src.get(i + 1) == Some(&'(') {
            if src.get(i + 2) == Some(&'(') {
                let close = scan_arith_end_depth(src, i + 3, depth_limit - 1)?;
                i = close + 1;
                continue;
            }
            let close = scan_cmd_sub_end_depth(src, i + 2, depth_limit - 1)?;
            i = close + 1;
            continue;
        }
        if !in_squote && !in_dquote {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn read_word(src: &[char], pos: usize) -> Result<(String, bool, usize), ShellError> {
    let mut in_squote = false;
    let mut in_dquote = false;
    let mut escaped = false;
    let mut quoted = false;
    let mut i = pos;
    let mut col = pos + 1;

    while let Some(&c) = src.get(i) {
        if escaped {
            escaped = false;
            i += 1;
            col += 1;
            continue;
        }
        if c == '\\' && !in_squote {
            escaped = true;
            quoted = true;
            i += 1;
            col += 1;
            continue;
        }
        if c == '\'' && !in_dquote {
            in_squote = !in_squote;
            quoted = true;
            i += 1;
            col += 1;
            continue;
        }
        if c == '"' && !in_squote {
            in_dquote = !in_dquote;
            quoted = true;
            i += 1;
            col += 1;
            continue;
        }
        if !in_squote && !in_dquote && (is_operator_char(c) || c == ' ' || c == '\t') {
            break;
        }
        if !in_squote && c == '$' && src.get(i + 1) == Some(&'(') {
            if src.get(i + 2) == Some(&'(') {
                let close = scan_arith_end(src, i + 3)
                    .ok_or_else(|| ShellError::lex("unfinished $(( expression", i + 4))?;
                i = close + 1;
                col = i + 1;
                continue;
            }
            let close = scan_cmd_sub_end(src, i + 2)
                .ok_or_else(|| ShellError::lex("unfinished $(", i + 3))?;
            i = close + 1;
            col = i + 1;
            continue;
        }
        if !in_squote && c == '$' && src.get(i + 1) == Some(&'{') {
            let (_, after) = read_braced_variable(src, i + 2)?;
            i = after;
            col = i + 1;
            continue;
        }
        i += 1;
        col += 1;
    }

    if in_squote || in_dquote {
        return Err(ShellError::lex("unclosed quote", col));
    }
    if escaped {
        return Err(ShellError::lex("trailing escape", col));
    }

    let raw = slice_text(src, pos, i).unwrap_or_default();
    Ok((raw, quoted, i))
}

fn push_op(tokens: &mut Vec<Token>, type_: TokenType) {
    tokens.push(Token {
        type_,
        value: None,
        quoted: false,
    });
}

fn push_value(tokens: &mut Vec<Token>, type_: TokenType, value: String) {
    tokens.push(Token {
        type_,
        value: Some(value),
        quoted: false,
    });
}

pub fn tokenize(line: &str) -> Result<Vec<Token>, ShellError> {
    let src: Vec<char> = line.chars().collect();
    let mut tokens: Vec<Token> = Vec::with_capacity(INIT_TOKEN_CAP);
    let mut pos = 0usize;

    while let Some(&c) = src.get(pos) {
        if c == ' ' || c == '\t' {
            pos += 1;
            continue;
        }

        let at_boundary =
            pos == 0 || matches!(src.get(pos.saturating_sub(1)).copied(), Some(' ' | '\t'));
        if c == '#' && at_boundary {
            break;
        }

        let next = src.get(pos + 1).copied();

        if c == '|' && next == Some('|') {
            push_op(&mut tokens, TokenType::Or);
            pos += 2;
            continue;
        }
        if c == '|' {
            push_op(&mut tokens, TokenType::Pipe);
            pos += 1;
            continue;
        }
        if c == '&' && next == Some('&') {
            push_op(&mut tokens, TokenType::And);
            pos += 2;
            continue;
        }
        if c == ';' {
            push_op(&mut tokens, TokenType::Semicolon);
            pos += 1;
            continue;
        }
        if c == '&' && next == Some('>') {
            push_op(&mut tokens, TokenType::RedirectBothOut);
            pos += 2;
            continue;
        }
        if c == '>' && next == Some('>') {
            push_op(&mut tokens, TokenType::RedirectAppend);
            pos += 2;
            continue;
        }
        if c == '>' && next == Some('|') {
            push_op(&mut tokens, TokenType::RedirectClobber);
            pos += 2;
            continue;
        }
        if c == '<' && next == Some('<') && src.get(pos + 2) == Some(&'-') {
            push_op(&mut tokens, TokenType::RedirectHeredocTab);
            pos += 3;
            continue;
        }
        if c == '<' && next == Some('<') {
            push_op(&mut tokens, TokenType::RedirectHeredoc);
            pos += 2;
            continue;
        }
        if c == '<' {
            push_op(&mut tokens, TokenType::RedirectIn);
            pos += 1;
            continue;
        }
        if c == '>' {
            push_op(&mut tokens, TokenType::RedirectOut);
            pos += 1;
            continue;
        }
        if c == '&' && next != Some('&') {
            push_op(&mut tokens, TokenType::Background);
            pos += 1;
            continue;
        }

        if c == '$' && next == Some('(') && src.get(pos + 2) == Some(&'(') {
            let start = pos + 3;
            let close = scan_arith_end(&src, start)
                .ok_or_else(|| ShellError::lex("unfinished $(( expression", start + 1))?;
            if word_continues_at(&src, close + 1) {
                let (word, quoted, after) = read_word(&src, pos)?;
                let type_ = if is_assignment_word(&word) {
                    TokenType::Assign
                } else {
                    TokenType::Word
                };
                tokens.push(Token {
                    type_,
                    value: Some(word),
                    quoted,
                });
                pos = after;
                continue;
            }
            let expr = slice_text(&src, start, close - 1)
                .ok_or_else(|| ShellError::lex("unfinished $(( expression", start + 1))?;
            push_value(&mut tokens, TokenType::Arith, expr);
            pos = close + 1;
            continue;
        }

        if c == '$' && next == Some('(') {
            let start = pos + 2;
            let close = scan_cmd_sub_end(&src, start)
                .ok_or_else(|| ShellError::lex("unfinished $(", start + 1))?;
            if word_continues_at(&src, close + 1) {
                let (word, quoted, after) = read_word(&src, pos)?;
                let type_ = if is_assignment_word(&word) {
                    TokenType::Assign
                } else {
                    TokenType::Word
                };
                tokens.push(Token {
                    type_,
                    value: Some(word),
                    quoted,
                });
                pos = after;
                continue;
            }
            let inner = slice_text(&src, start, close)
                .ok_or_else(|| ShellError::lex("unfinished $(", start + 1))?;
            let full = format!("$({})", inner);
            tokens.push(Token {
                type_: TokenType::Word,
                value: Some(full),
                quoted: false,
            });
            pos = close + 1;
            continue;
        }

        if c == '$' {
            if next == Some('{') {
                let (var, after) = read_braced_variable(&src, pos + 2)?;
                if word_continues_at(&src, after) {
                    let (word, quoted, word_after) = read_word(&src, pos)?;
                    let type_ = if is_assignment_word(&word) {
                        TokenType::Assign
                    } else {
                        TokenType::Word
                    };
                    tokens.push(Token {
                        type_,
                        value: Some(word),
                        quoted,
                    });
                    pos = word_after;
                    continue;
                }
                push_value(&mut tokens, TokenType::VarBrace, var);
                pos = after;
                continue;
            }
            if let Some((name, after)) = read_variable_name(&src, pos + 1) {
                if word_continues_at(&src, after) {
                    let (word, quoted, word_after) = read_word(&src, pos)?;
                    let type_ = if is_assignment_word(&word) {
                        TokenType::Assign
                    } else {
                        TokenType::Word
                    };
                    tokens.push(Token {
                        type_,
                        value: Some(word),
                        quoted,
                    });
                    pos = word_after;
                    continue;
                }
                push_value(&mut tokens, TokenType::Var, name);
                pos = after;
                continue;
            }
        }

        if c == '(' {
            push_op(&mut tokens, TokenType::GroupOpen);
            pos += 1;
            continue;
        }
        if c == ')' {
            push_op(&mut tokens, TokenType::GroupClose);
            pos += 1;
            continue;
        }

        let (word, quoted, after) = read_word(&src, pos)?;
        let type_ = if is_assignment_word(&word) {
            TokenType::Assign
        } else {
            TokenType::Word
        };
        tokens.push(Token {
            type_,
            value: Some(word),
            quoted,
        });
        pos = after;
    }

    Ok(tokens)
}

fn is_assignment_word(word: &str) -> bool {
    let name_end = match word.find('=') {
        Some(i) => i,
        None => return false,
    };
    let name = match word.get(..name_end) {
        Some(name) => name,
        None => return false,
    };
    if name.is_empty() {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokenize_ok(line: &str) -> Vec<Token> {
        let result = tokenize(line);
        assert!(
            result.is_ok(),
            "expected tokenization to succeed for {:?}",
            line
        );
        result.unwrap_or_default()
    }

    fn types(line: &str) -> Vec<TokenType> {
        tokenize_ok(line).into_iter().map(|t| t.type_).collect()
    }

    fn values(line: &str) -> Vec<String> {
        tokenize_ok(line)
            .into_iter()
            .map(|t| t.value.unwrap_or_default())
            .collect()
    }

    #[test]
    fn empty_input_yields_no_tokens() {
        assert!(tokenize("").is_ok_and(|tokens| tokens.is_empty()));
        assert!(tokenize("   \t  ").is_ok_and(|tokens| tokens.is_empty()));
    }

    #[test]
    fn simple_words() {
        assert_eq!(types("ls -la"), vec![TokenType::Word, TokenType::Word]);
        assert_eq!(values("ls -la"), vec!["ls", "-la"]);
    }

    #[test]
    fn single_quotes_group_without_expansion() {
        let toks = tokenize_ok("'a b'");
        assert_eq!(toks.len(), 1);
        let Some(tok) = toks.first() else {
            unreachable!();
        };
        assert_eq!(tok.type_, TokenType::Word);
        assert_eq!(tok.value.as_deref(), Some("'a b'"));
        assert!(tok.quoted);
    }

    #[test]
    fn unclosed_single_quote_is_error() {
        assert!(tokenize("'abc").is_err());
    }

    #[test]
    fn trailing_backslash_is_error() {
        assert!(tokenize("abc\\").is_err());
    }

    #[test]
    fn backslash_escape_makes_next_char_literal() {
        let toks = tokenize_ok("a\\ b");
        assert_eq!(toks.len(), 1);
        let Some(tok) = toks.first() else {
            unreachable!();
        };
        assert_eq!(tok.value.as_deref(), Some("a\\ b"));
        assert!(tok.quoted);
    }

    #[test]
    fn operators_are_detected() {
        assert_eq!(
            types("a | b"),
            vec![TokenType::Word, TokenType::Pipe, TokenType::Word]
        );
    }

    #[test]
    fn and_or_operators() {
        assert_eq!(
            types("a && b || c"),
            vec![
                TokenType::Word,
                TokenType::And,
                TokenType::Word,
                TokenType::Or,
                TokenType::Word
            ]
        );
    }

    #[test]
    fn redirections() {
        assert_eq!(
            types("cat < in > out"),
            vec![
                TokenType::Word,
                TokenType::RedirectIn,
                TokenType::Word,
                TokenType::RedirectOut,
                TokenType::Word
            ]
        );
    }

    #[test]
    fn append_and_heredoc() {
        assert_eq!(
            types("cmd >> f"),
            vec![TokenType::Word, TokenType::RedirectAppend, TokenType::Word]
        );
        assert_eq!(
            types("cmd << EOF"),
            vec![TokenType::Word, TokenType::RedirectHeredoc, TokenType::Word]
        );
        assert_eq!(
            types("cmd <<- EOF"),
            vec![
                TokenType::Word,
                TokenType::RedirectHeredocTab,
                TokenType::Word
            ]
        );
    }

    #[test]
    fn background_and_clobber() {
        assert_eq!(types("cmd &"), vec![TokenType::Word, TokenType::Background]);
        assert_eq!(
            types("cmd >| f"),
            vec![TokenType::Word, TokenType::RedirectClobber, TokenType::Word]
        );
        assert_eq!(
            types("cmd &> f"),
            vec![TokenType::Word, TokenType::RedirectBothOut, TokenType::Word]
        );
    }

    #[test]
    fn comments_start_at_word_boundary() {
        assert_eq!(types("ls # comment"), vec![TokenType::Word]);
        assert_eq!(types("# full comment"), vec![]);
    }

    #[test]
    fn hash_in_word_is_not_a_comment() {
        let toks = tokenize_ok("a#b");
        assert_eq!(toks.len(), 1);
        let Some(tok) = toks.first() else {
            unreachable!();
        };
        assert_eq!(tok.value.as_deref(), Some("a#b"));
    }

    #[test]
    fn variable_tokens() {
        assert_eq!(types("$HOME"), vec![TokenType::Var]);
        assert_eq!(values("$HOME"), vec!["HOME"]);
        assert_eq!(types("${PATH}"), vec![TokenType::VarBrace]);
        assert_eq!(values("${PATH}"), vec!["PATH"]);
    }

    #[test]
    fn special_variable_names() {
        assert_eq!(values("$?"), vec!["?"]);
        assert_eq!(values("$*"), vec!["*"]);
        assert_eq!(values("$@"), vec!["@"]);
        assert_eq!(values("$!"), vec!["!"]);
        assert_eq!(values("$1"), vec!["1"]);
    }

    #[test]
    fn unquoted_assignment_word_is_assign_token() {
        assert_eq!(types("x=5"), vec![TokenType::Assign]);
        assert_eq!(values("x=5"), vec!["x=5"]);
        assert_eq!(types("_name=value"), vec![TokenType::Assign]);
    }

    #[test]
    fn quoted_value_assignment_is_assign_token() {
        assert_eq!(types("x=\"a b\""), vec![TokenType::Assign]);
        assert_eq!(values("x=\"a b\""), vec!["x=\"a b\""]);
        assert_eq!(types("x='single'"), vec![TokenType::Assign]);
    }

    #[test]
    fn quoted_name_is_not_an_assignment() {
        assert_eq!(types("\"x\"=5"), vec![TokenType::Word]);
    }

    #[test]
    fn arithmetic_expansion() {
        assert_eq!(types("$(( 1 + 2 ))"), vec![TokenType::Arith]);
        assert_eq!(values("$(( 1 + 2 ))"), vec![" 1 + 2 "]);
    }

    #[test]
    fn unlimited_dollar_parens_are_errors() {
        assert!(tokenize("$(( 1 +").is_err());
    }

    #[test]
    fn command_substitution_is_a_word() {
        let toks = tokenize_ok("$(echo hi)");
        assert_eq!(toks.len(), 1);
        let Some(tok) = toks.first() else {
            unreachable!();
        };
        assert_eq!(tok.type_, TokenType::Word);
        assert_eq!(tok.value.as_deref(), Some("$(echo hi)"));
        assert!(!tok.quoted);
    }

    #[test]
    fn command_substitution_nested_is_captured_raw() {
        let toks = tokenize_ok("$(echo $(echo hi))");
        assert_eq!(toks.len(), 1);
        let Some(tok) = toks.first() else {
            unreachable!();
        };
        assert_eq!(tok.value.as_deref(), Some("$(echo $(echo hi))"));
    }

    #[test]
    fn unclosed_command_substitution_is_error() {
        assert!(tokenize("$(echo").is_err());
    }

    #[test]
    fn unclosed_brace_variable_is_error() {
        assert!(tokenize("${PATH").is_err());
    }

    #[test]
    fn single_char_dollar_is_word() {
        let toks = tokenize_ok("$ x");
        assert_eq!(toks.len(), 2);
        let Some(tok) = toks.first() else {
            unreachable!();
        };
        assert_eq!(tok.value.as_deref(), Some("$"));
    }

    #[test]
    fn variable_and_arith_continuations_stay_single_word() {
        assert_eq!(types("$p:$q"), vec![TokenType::Word]);
        assert_eq!(values("$p:$q"), vec!["$p:$q"]);
        assert_eq!(types("${HOME}/bin"), vec![TokenType::Word]);
        assert_eq!(values("${HOME}/bin"), vec!["${HOME}/bin"]);
        assert_eq!(types("$((1+2))x"), vec![TokenType::Word]);
        assert_eq!(values("$((1+2))x"), vec!["$((1+2))x"]);
        assert_eq!(types("$a$(echo b)"), vec![TokenType::Word]);
        assert_eq!(values("$a$(echo b)"), vec!["$a$(echo b)"]);
        assert_eq!(types("${a:-b c}d"), vec![TokenType::Word]);
        assert_eq!(values("${a:-b c}d"), vec!["${a:-b c}d"]);
    }

    #[test]
    fn nested_quoted_command_substitution_scans_properly() {
        let input = "$(echo \"$(echo \"a)b\")\")";
        let toks = tokenize_ok(input);
        assert_eq!(toks.len(), 1);
        assert_eq!(values(input), vec![input]);
    }

    #[test]
    fn unfinished_arith_with_single_closing_paren_is_error() {
        assert!(tokenize("$((1+2)").is_err());
        assert!(tokenize("x$((1+2)").is_err());
    }
}
