use std::collections::HashMap;
use std::fmt::Debug;

use std::rc::Rc;
use std::time::SystemTime;
use std::vec;

use crate::runtime::markdown::Span;
use crate::runtime::templating::parser::{BinaryOperator, TemplateParser};

#[derive(Debug, Clone)]
pub struct TemplateInfo {
    pub input: String,
    pub newlines: Vec<usize>,
    pub last_modified: SystemTime,
}

#[derive(Debug, Clone)]
pub struct TemplatePosData {
    pub file: Rc<str>,
    pub span: Option<Span>,
}

#[derive(Clone, Debug)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, PartialEq, Clone)]
pub enum TemplateToken {
    Text(Span),
    Number(Span),
    Identifier(Span),
    Literal(Span),
    Dot(Span),
    Comma(Span),
    BracketOpen(Span),
    BracketClose(Span),
    ParensOpen(Span),
    ParensClose(Span),
    Whitespace(Span),
    If(Span),
    Else(Span),
    For(Span),
    In(Span),
    EndIf(Span),
    QuestionMark(Span),
    Range(Span),
    EndElse(Span),
    EndFor(Span),
    NewLine(Span),
    Block(Span),
    EndBlock(Span),
    Extends(Span),
    Skip(Span),

    Plus(Span),
    Minus(Span),
    Star(Span),
    Slash(Span),
    Percent(Span),

    Equals(Span),
    EqualEqual(Span),
    BangEqual(Span),
    LessThan(Span),
    LessThanEqual(Span),
    GreaterThan(Span),
    GreaterThanEqual(Span),
    Let(Span),

    AndAnd(Span),
    OrOr(Span),
}

#[derive(Debug, PartialEq, Clone)]
pub enum TemplateTokenTyp {
    Text,
    Identifier,
    Literal,
    If,
    Else,
    For,
    In,
    EndIf,
    EndElse,
    EndFor,
    Block,
    EndBlock,
    Extends,
    NewLine,
    QuestionMark,
    Range,
    Whitespace,
    Dot,
    Comma,
    BracketOpen,
    BracketClose,
    ParensOpen,
    ParensClose,
    Number,
    Skip,

    Plus,
    Minus,
    Star,
    Slash,
    Percent,

    Equals,
    EqualEqual,
    BangEqual,
    LessThan,
    LessThanEqual,
    GreaterThan,
    GreaterThanEqual,

    AndAnd,
    OrOr,
    Let,
}

impl TemplateToken {
    pub fn typ(&self) -> TemplateTokenTyp {
        use TemplateToken as Token;
        use TemplateTokenTyp as Typ;

        match self {
            Token::Text(_) => Typ::Text,
            Token::Number(_) => Typ::Number,
            Token::Identifier(_) => Typ::Identifier,
            Token::If(_) => Typ::If,
            Token::Else(_) => Typ::Else,
            Token::For(_) => Typ::For,
            Token::In(_) => Typ::In,
            Token::EndIf(_) => Typ::EndIf,
            Token::EndElse(_) => Typ::EndElse,
            Token::EndFor(_) => Typ::EndFor,
            Token::Block(_) => Typ::Block,
            Token::BracketOpen(_) => Typ::BracketOpen,
            Token::BracketClose(_) => Typ::BracketClose,
            Token::ParensOpen(_) => Typ::ParensOpen,
            Token::ParensClose(_) => Typ::ParensClose,
            Token::QuestionMark(_) => Typ::QuestionMark,
            Token::Range(_) => Typ::Range,
            Token::EndBlock(_) => Typ::EndBlock,
            Token::Extends(_) => Typ::Extends,
            Token::NewLine(_) => Typ::NewLine,
            Token::Whitespace(_) => Typ::Whitespace,
            Token::Dot(_) => Typ::Dot,
            Token::Comma(_) => Typ::Comma,
            Token::Literal(_) => Typ::Literal,
            Token::Skip(_) => Typ::Skip,
            Token::Plus(_) => Typ::Plus,
            Token::Minus(_) => Typ::Minus,
            Token::Star(_) => Typ::Star,
            Token::Slash(_) => Typ::Slash,
            Token::Percent(_) => Typ::Percent,
            Token::Equals(_) => Typ::Equals,
            Token::EqualEqual(_) => Typ::EqualEqual,
            Token::BangEqual(_) => Typ::BangEqual,
            Token::LessThan(_) => Typ::LessThan,
            Token::LessThanEqual(_) => Typ::LessThanEqual,
            Token::GreaterThan(_) => Typ::GreaterThan,
            Token::GreaterThanEqual(_) => Typ::GreaterThanEqual,
            Token::AndAnd(_) => Typ::AndAnd,
            Token::OrOr(_) => Typ::OrOr,
            Token::Let(_) => Typ::Let,
        }
    }

    pub fn span(&self) -> &Span {
        match self {
            Self::Text(span)
            | Self::Number(span)
            | Self::Identifier(span)
            | Self::Dot(span)
            | Self::Comma(span)
            | Self::Whitespace(span)
            | Self::If(span)
            | Self::Else(span)
            | Self::For(span)
            | Self::In(span)
            | Self::QuestionMark(span)
            | Self::Range(span)
            | Self::EndIf(span)
            | Self::BracketOpen(span)
            | Self::BracketClose(span)
            | Self::ParensOpen(span)
            | Self::ParensClose(span)
            | Self::EndElse(span)
            | Self::EndFor(span)
            | Self::NewLine(span)
            | Self::Block(span)
            | Self::EndBlock(span)
            | Self::Extends(span)
            | Self::Literal(span)
            | Self::Plus(span)
            | Self::Minus(span)
            | Self::Star(span)
            | Self::Slash(span)
            | Self::Percent(span)
            | Self::EqualEqual(span)
            | Self::Equals(span)
            | Self::BangEqual(span)
            | Self::LessThan(span)
            | Self::LessThanEqual(span)
            | Self::GreaterThan(span)
            | Self::GreaterThanEqual(span)
            | Self::AndAnd(span)
            | Self::OrOr(span)
            | Self::Let(span)
            | Self::Skip(span) => span,
        }
    }

    pub fn span_owned(self) -> Span {
        match self {
            Self::Text(span)
            | Self::Number(span)
            | Self::Identifier(span)
            | Self::Dot(span)
            | Self::Comma(span)
            | Self::Whitespace(span)
            | Self::If(span)
            | Self::Else(span)
            | Self::For(span)
            | Self::In(span)
            | Self::QuestionMark(span)
            | Self::Range(span)
            | Self::EndIf(span)
            | Self::BracketOpen(span)
            | Self::BracketClose(span)
            | Self::ParensOpen(span)
            | Self::ParensClose(span)
            | Self::EndElse(span)
            | Self::EndFor(span)
            | Self::NewLine(span)
            | Self::Block(span)
            | Self::EndBlock(span)
            | Self::Extends(span)
            | Self::Literal(span)
            | Self::Plus(span)
            | Self::Minus(span)
            | Self::Star(span)
            | Self::Slash(span)
            | Self::Percent(span)
            | Self::Equals(span)
            | Self::EqualEqual(span)
            | Self::BangEqual(span)
            | Self::LessThan(span)
            | Self::LessThanEqual(span)
            | Self::GreaterThan(span)
            | Self::GreaterThanEqual(span)
            | Self::AndAnd(span)
            | Self::OrOr(span)
            | Self::Let(span)
            | Self::Skip(span) => span,
        }
    }

    pub fn start(&self) -> usize {
        self.span().start
    }

    pub fn end(&self) -> usize {
        self.span().end
    }

    pub fn as_binary_operator(&self) -> Option<BinaryOperator> {
        match self {
            Self::Plus(_) => Some(BinaryOperator::Addition),
            Self::Minus(_) => Some(BinaryOperator::Subtraction),
            Self::Star(_) => Some(BinaryOperator::Multiplication),
            Self::Slash(_) => Some(BinaryOperator::Division),
            Self::Percent(_) => Some(BinaryOperator::Modulo),
            Self::EqualEqual(_) => Some(BinaryOperator::Equal),
            Self::BangEqual(_) => Some(BinaryOperator::NotEqual),
            Self::LessThan(_) => Some(BinaryOperator::LessThan),
            Self::LessThanEqual(_) => Some(BinaryOperator::LessThanEqual),
            Self::GreaterThan(_) => Some(BinaryOperator::MoreThan),
            Self::GreaterThanEqual(_) => Some(BinaryOperator::MoreThanEqual),
            Self::AndAnd(_) => Some(BinaryOperator::And),
            Self::OrOr(_) => Some(BinaryOperator::Or),
            _ => None,
        }
    }
}

// === Template lexer
pub struct TemplateLexer<'a> {
    file_path: Rc<str>,
    input: &'a str,
    newlines: Vec<usize>,
}

impl<'a> TemplateLexer<'a> {
    pub fn lex(file_path: Rc<str>, input: &'a str) -> TemplateParser<'a> {
        use TemplateToken::*;

        let mut lexer = TemplateLexer {
            file_path,
            input,
            newlines: vec![],
        };

        let mut tokens = vec![];
        let input: &'a str = lexer.input;

        let mut text_start = 0;
        let mut cursor = 0;

        while cursor < input.len() {
            let rest = &input[cursor..];

            if rest.starts_with("<!--")
                && let Some(comment_len) = rest.find("-->")
            {
                cursor += comment_len;
            }

            if rest.starts_with("{{") {
                if text_start < cursor {
                    tokens.push(Text(Span::from_double(text_start, cursor)));
                }
                let code_start = cursor + 2;

                let Some(code_len) = input[code_start..].find("}}") else {
                    // Not closed
                    tokens.push(Text(Span::from_double(cursor, input.len())));
                    cursor = input.len();
                    text_start = cursor;
                    break;
                };

                let code_end = code_start + code_len;

                tokens.extend(lexer.lex_code(code_start, code_end));
                cursor = code_end + 2;
                text_start = cursor;
            } else if let Some(c) = rest.chars().next() {
                if c == '\n' {
                    lexer.newlines.push(cursor + 1);
                }

                cursor += c.len_utf8();
            }
        }

        if text_start < input.len() {
            tokens.push(Text(Span::from_double(text_start, input.len())));
        }
        TemplateParser {
            file_path: lexer.file_path,
            input: lexer.input,
            newlines: lexer.newlines,
            blocks: HashMap::new(),
            stream: TokenStream::new(tokens),
        }
    }

    fn lex_code(&mut self, start: usize, end: usize) -> Vec<TemplateToken> {
        use TemplateToken::*;

        type LookupTable<'a> = &'a [(&'a str, fn(Span) -> TemplateToken)];

        const KEYWORDS: LookupTable = &[
            ("endBlock", EndBlock),
            ("endElse", EndElse),
            ("extends", Extends),
            ("endFor", EndFor),
            ("endIf", EndIf),
            ("block", Block),
            ("skip", Skip),
            ("else", Else),
            ("for", For),
            ("let", Let),
            ("if", If),
            ("in", In),
        ];

        let input: &'a str = self.input;
        let mut tokens = vec![];

        let mut cursor = start;

        let mut start_ident = start;
        while cursor < end {
            let rest = &input[cursor..];

            let single = |token: fn(Span) -> TemplateToken| {
                (token(Span::from_double(cursor, cursor + 1)), 1)
            };
            let double = |token: fn(Span) -> TemplateToken| {
                (token(Span::from_double(cursor, cursor + 2)), 2)
            };

            if let Some((token, length)) =
                match rest.chars().next().expect("non-empty rest invariant") {
                    '.' if (rest.starts_with("..")) => Some(double(Range)),
                    '.' => Some(single(Dot)),
                    ',' => Some(single(Comma)),
                    '[' => Some(single(BracketOpen)),
                    ']' => Some(single(BracketClose)),
                    '(' => Some(single(ParensOpen)),
                    ')' => Some(single(ParensClose)),
                    '+' => Some(single(Plus)),
                    '-' => Some(single(Minus)),
                    '*' => Some(single(Star)),
                    '/' => Some(single(Slash)),
                    '%' => Some(single(Percent)),
                    '=' if (rest.starts_with("==")) => Some(double(EqualEqual)),
                    '=' => Some(single(Equals)),
                    '<' if (rest.starts_with("<=")) => Some(double(LessThanEqual)),
                    '<' => Some(single(LessThan)),
                    '>' if (rest.starts_with(">=")) => Some(double(GreaterThanEqual)),
                    '>' => Some(single(GreaterThan)),
                    '&' if (rest.starts_with("&&")) => Some(double(AndAnd)),
                    '|' if (rest.starts_with("||")) => Some(double(OrOr)),
                    '?' => Some(single(QuestionMark)),

                    '\n' => {
                        let next = cursor + 1;
                        self.newlines.push(next);
                        Some(single(NewLine))
                    }

                    ' ' => {
                        let length = rest.chars().take_while(|&c| c == ' ').count();
                        Some((
                            Whitespace(Span::from_double(cursor, cursor + length)),
                            length,
                        ))
                    }

                    '"' => {
                        let start = cursor + 1;
                        let Some(path_len) = input[start..end].find('"') else {
                            tokens.push(Literal(Span::from_double(start, input.len())));
                            break;
                        };

                        start_ident = cursor;
                        Some((
                            Literal(Span::from_double(start, start + path_len)),
                            path_len + 2,
                        ))
                    }

                    _ => None,
                }
            {
                Self::flush_ident(&mut tokens, input, start_ident, cursor);

                tokens.push(token);
                cursor += length;
                start_ident = cursor;
                continue;
            } else if let Some((make_token, keyword_end)) =
                KEYWORDS.iter().find_map(|(keyword, make_token)| {
                    if !rest.starts_with(keyword) {
                        return None;
                    }

                    let keyword_end = cursor + keyword.len();

                    // Do not tokenize the "if" in identifiers such as "iffy"
                    if Self::valid_keyword(input, cursor, keyword_end) {
                        Some((make_token, keyword_end))
                    } else {
                        None
                    }
                })
            {
                Self::flush_ident(&mut tokens, input, start_ident, cursor);

                tokens.push(make_token(Span::from_double(cursor, keyword_end)));
                cursor = keyword_end;
                start_ident = cursor;
            } else {
                cursor += 1;
            }
        }
        Self::flush_ident(&mut tokens, input, start_ident, end);

        tokens
    }

    fn valid_keyword(input: &str, start: usize, end: usize) -> bool {
        let valid_before = input[..start]
            .chars()
            .next_back()
            .is_none_or(|c| matches!(c, ' ' | '\n' | '{' | '}' | ',' | '['));

        let valid_after = input[end..]
            .chars()
            .next()
            .is_none_or(|c| matches!(c, ' ' | '\n' | '{' | '}' | ',' | ']'));

        valid_before && valid_after
    }

    fn flush_ident(tokens: &mut Vec<TemplateToken>, input: &str, start: usize, end: usize) {
        if start >= end {
            return;
        }

        let span = Span::from_double(start, end);
        let text = &input[start..end];

        if text.bytes().all(|c| c.is_ascii_digit()) {
            tokens.push(TemplateToken::Number(span));
        } else if text.ends_with('?') {
            let literal_span = Span::from_double(span.start, span.end - 1);
            let question_mark_span = Span::from_single(span.end);

            tokens.push(TemplateToken::Identifier(literal_span));
            tokens.push(TemplateToken::QuestionMark(question_mark_span));
        } else {
            tokens.push(TemplateToken::Identifier(span));
        }
    }
}

#[derive(Debug)]
pub struct TokenStream {
    tokens: Vec<TemplateToken>,
    pub cursor: usize,
}

impl TokenStream {
    pub fn new(tokens: Vec<TemplateToken>) -> Self {
        Self { tokens, cursor: 0 }
    }

    pub fn peek(&self) -> Option<&TemplateToken> {
        self.tokens.get(self.cursor)
    }

    pub fn next(&mut self) -> Option<&TemplateToken> {
        let index = self.cursor;
        self.cursor += 1;
        self.tokens.get(index)
    }

    pub fn skip(&mut self, count: usize) {
        self.cursor += count;
    }

    pub fn position(&self) -> usize {
        self.cursor
    }

    pub fn try_consume(&mut self, expected: TemplateTokenTyp) -> Option<&TemplateToken> {
        if self.peek()?.typ() == expected {
            self.next()
        } else {
            None
        }
    }
}
