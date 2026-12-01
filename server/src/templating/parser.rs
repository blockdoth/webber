use crate::runtime::markdown::Span;
use crate::runtime::templating::error::{TemplateError, TemplateErrorMsg};
use crate::runtime::templating::lexer::TokenStream;
use crate::runtime::templating::lexer::{TemplateInfo, TemplatePosData};
use crate::runtime::templating::lexer::{TemplateLexer, TemplateToken, TemplateTokenTyp};
use crate::runtime::templating::render::Template;
use std::collections::HashMap;
use std::fmt::Debug;

use std::rc::Rc;
use std::time::SystemTime;
use std::vec;

#[derive(Debug, Clone)]
pub struct TemplateNode {
    pub typ: TemplateNodeTyp,
    pub pos: TemplatePosData,
}

#[derive(Debug, Clone)]
pub enum UnaryOperator {
    Not,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BinaryOperator {
    Multiplication,
    Division,
    Modulo,
    Addition,
    Subtraction,
    Equal,
    NotEqual,
    LessThan,
    LessThanEqual,
    MoreThan,
    MoreThanEqual,
    And,
    Or,
}

impl BinaryOperator {
    fn precedence(&self) -> usize {
        match self {
            BinaryOperator::Multiplication => 7,
            BinaryOperator::Division => 7,
            BinaryOperator::Modulo => 7,
            BinaryOperator::Addition => 6,
            BinaryOperator::Subtraction => 6,
            BinaryOperator::Equal => 5,
            BinaryOperator::NotEqual => 5,
            BinaryOperator::LessThan => 5,
            BinaryOperator::LessThanEqual => 5,
            BinaryOperator::MoreThan => 5,
            BinaryOperator::MoreThanEqual => 5,
            BinaryOperator::And => 4,
            BinaryOperator::Or => 3,
        }
    }
}

#[derive(Debug, Clone)]
pub enum TemplateNodeTyp {
    Statement(TemplateStatement),
    Expr(TemplateExpr),
}

#[derive(Debug, Clone)]
pub enum TemplateExpr {
    // Grouping(Vec<TemplateNode>),
    Literal(String),
    Number(i64),
    Bool(bool),
    Variable(String),
    Field {
        parent: Box<TemplateNode>,
        parent_name: String,
        name: String,
        optional: bool,
    },
    Index {
        parent: Box<TemplateNode>,
        var: Box<TemplateNode>,
    },
    Range {
        parent: Box<TemplateNode>,
        start: Option<Box<TemplateNode>>,
        end: Option<Box<TemplateNode>>,
    },
    BinaryOp {
        op: BinaryOperator,
        left: Box<TemplateNode>,
        right: Box<TemplateNode>,
    },
    UnaryOp {
        op: UnaryOperator,
        operand: Box<TemplateNode>,
    },
    Function {
        name: BuildInFunction,
        args: Vec<TemplateNode>,
    },
}

#[derive(Debug, Clone)]
pub enum BuildInFunction {
    DateString,
    DateNumber,
    Len,
    Sort,
}

impl BuildInFunction {
    fn parse(input: &str) -> Option<Self> {
        use BuildInFunction::*;
        match input {
            "date" => Some(DateString),
            "date_num" => Some(DateNumber),
            "len" => Some(Len),
            "sort" => Some(Sort),
            _ => None,
        }
    }

    fn arity(&self) -> usize {
        use BuildInFunction::*;
        match self {
            DateString => 2,
            DateNumber => 2,
            Len => 1,
            Sort => 2,
        }
    }
}

#[derive(Debug, Clone)]
pub enum TemplateStatement {
    Html(String),
    If {
        condition: Box<TemplateNode>,
        then_branch: Vec<TemplateNode>,
        else_branch: Option<Vec<TemplateNode>>,
    },
    For {
        iter_bind: ForIterBind,
        iter_src: Box<TemplateNode>,
        body: Vec<TemplateNode>,
    },
    Block {
        ident: String,
        body: Vec<TemplateNode>,
    },
    Assingment {
        name: String,
        value: Box<TemplateNode>,
        rest: Vec<TemplateNode>,
    },
}

#[derive(Debug, Clone)]
pub enum ForIterBind {
    Simple(String),
    Object((String, String)), // TODO expand
}

#[derive(Clone, Debug, PartialEq)]
pub enum TemplateStatementKind {
    If,
    For,
    Block,
    Content,
    Expr,
    // ---
    Text,
    Date,
    Variable,
    Bool,
    Number,
    Field,
    Index,
    Grouping,
    BinaryOp,
    UnaryOp,
    Range,
}

#[derive(Debug)]
pub struct TemplateParser<'a> {
    pub file_path: Rc<str>,
    pub input: &'a str,
    pub newlines: Vec<usize>,
    pub blocks: HashMap<String, Vec<TemplateNode>>,
    pub stream: TokenStream,
}

impl TemplateParser<'_> {
    pub fn parse(input: &str, file_path: &str) -> Result<Template, TemplateError> {
        let file_path: Rc<str> = Rc::from(file_path);
        let mut parser = TemplateLexer::lex(file_path.clone(), input);

        let parent = parser.parse_parent();
        let template = parser.parse_until(&[])?;

        // println!("{template:#?}");

        Ok(Template {
            template,
            parent,
            blocks: parser.blocks,
            origin_file: file_path,
            last_modified: SystemTime::now(),
            input: input.to_owned(),
            newlines: parser.newlines,
        })
    }
    // todo unfuck
    fn show_next_n_tokens(&mut self, mut n: usize) {
        print!("next {n} tokens: ");
        let cursor_before = self.stream.cursor;
        while n > 0 {
            if let Some(tok) = self.stream.next() {
                let tok_str = tok.span().to_str(self.input);
                match tok {
                    TemplateToken::Text(_) => print!("_{tok_str}_, "),
                    TemplateToken::Number(_) => print!("{tok_str}, "),
                    TemplateToken::Identifier(_) => print!("\'{tok_str}\', "),
                    TemplateToken::Literal(_) => print!("\"{tok_str}\", "),
                    _ => print!("{:?}, ", tok.typ()),
                }
            }
            n -= 1;
        }
        self.stream.cursor = cursor_before;
        println!();
    }

    fn parse_parent(&mut self) -> Option<String> {
        self.stream.try_consume(TemplateTokenTyp::Extends)?;
        self.stream.try_consume(TemplateTokenTyp::Whitespace)?;
        let node = self.stream.try_consume(TemplateTokenTyp::Literal)?;

        Some(node.span().to_str(self.input).to_owned())
    }

    fn span_to_position(&self, span: Span) -> TemplatePosData {
        TemplatePosData {
            file: self.file_path.clone(),
            span: Some(span),
        }
    }

    fn range_to_position(&self, start: usize, end: usize) -> TemplatePosData {
        TemplatePosData {
            file: self.file_path.clone(),
            span: Some(Span::from_double(start, end)),
        }
    }

    fn error(&self, typ: TemplateErrorMsg, pos: TemplatePosData) -> TemplateError {
        TemplateError {
            typ,
            pos: Some(pos),
            info: Some(Box::new(TemplateInfo {
                input: self.input.to_owned(),
                newlines: self.newlines.clone(),
                last_modified: SystemTime::now(),
            })),
        }
    }

    fn parse_until(
        &mut self,
        stop: &[TemplateTokenTyp],
    ) -> Result<Vec<TemplateNode>, TemplateError> {
        use TemplateToken::*;
        let mut parsed_nodes = vec![];

        while let Some(next_token) = self.stream.peek() {
            if stop.contains(&next_token.typ()) {
                break;
            }

            let nodes = match next_token {
                Let(_) => self.parse_assignment()?,
                If(_) => self.parse_if()?,
                For(_) => self.parse_for()?,
                Block(_) => self.parse_block()?,
                Whitespace(_) | NewLine(_) => {
                    self.stream.skip(1);
                    continue;
                }
                Extends(span) => {
                    return Err(self.error(
                        TemplateErrorMsg::ExtendsNotFirstLine,
                        self.span_to_position(span.clone()),
                    ));
                }
                Identifier(_) => self.parse_expression()?,

                Text(_) => {
                    let text_span = self.consume(TemplateTokenTyp::Text)?;
                    let text_str = text_span.to_str(self.input).to_string();
                    TemplateNode {
                        typ: TemplateNodeTyp::Statement(TemplateStatement::Html(text_str)),
                        pos: self.position_from_span(text_span),
                    }
                }
                tok => {
                    return Err(self.error(
                        TemplateErrorMsg::DidNotExpectToken(tok.typ()),
                        self.range_to_position(tok.start(), tok.end()),
                    ));
                }
            };

            parsed_nodes.push(nodes);
        }

        Ok(parsed_nodes)
    }

    fn position_from_span(&self, span: Span) -> TemplatePosData {
        TemplatePosData {
            file: self.file_path.clone(),
            span: Some(span),
        }
    }

    fn position_from_self(&self) -> TemplatePosData {
        TemplatePosData {
            file: self.file_path.clone(),
            span: None,
        }
    }
    fn position_at_eof(&self) -> TemplatePosData {
        TemplatePosData {
            file: self.file_path.clone(),
            span: Some(Span::from_single(self.input.len())),
        }
    }

    fn consume(&mut self, expected: TemplateTokenTyp) -> Result<Span, TemplateError> {
        let Some(token) = self.stream.peek() else {
            return Err(self.error(TemplateErrorMsg::UnexpectedEOF, self.position_at_eof()));
        };

        if token.typ() != expected {
            return Err(self.error(
                TemplateErrorMsg::UnexpectedToken(token.typ(), expected),
                self.span_to_position(token.span().clone()),
            ));
        }

        Ok(self.stream.next().unwrap().span().clone())
    }

    fn parse_assignment(&mut self) -> Result<TemplateNode, TemplateError> {
        use TemplateTokenTyp::*;
        let start_tok = self.consume(Let)?;
        self.consume(Whitespace)?;
        let name_span = self.consume(Identifier)?;
        let name = name_span.to_str(self.input).to_string();
        self.stream.try_consume(Whitespace);
        self.consume(Equals)?;
        self.stream.try_consume(Whitespace);

        let value = Box::new(self.parse_expression()?);
        let rest = self.parse_until(&[EndBlock])?; // TODO, migth cause problems in the future
        // self.show_next_n_tokens(3);
        Ok(TemplateNode {
            pos: self.range_to_position(
                start_tok.start,
                value.pos.span.clone().expect("invariant").end,
            ),
            typ: TemplateNodeTyp::Statement(TemplateStatement::Assingment { name, value, rest }),
        })
    }

    fn parse_if(&mut self) -> Result<TemplateNode, TemplateError> {
        use TemplateTokenTyp::*;

        let start_tok = self.consume(If)?;
        self.consume(Whitespace)?;

        let condition = Box::new(self.parse_expression()?);

        let then_branch = self.parse_until(&[Else, EndIf])?;

        let next_tok = self.stream.peek().unwrap();
        match next_tok.typ() {
            Else => {
                // Self::show_next_n_tokens(tokens, 3);
                self.consume(Else)?;
                let else_branch = Some(self.parse_until(&[EndElse])?);
                let end_tok = self.consume(EndElse)?;
                Ok(TemplateNode {
                    typ: TemplateNodeTyp::Statement(TemplateStatement::If {
                        condition,
                        then_branch,
                        else_branch,
                    }),
                    pos: self.range_to_position(start_tok.start, end_tok.end),
                })
            }
            EndIf => {
                let end_tok = self.consume(EndIf)?;

                Ok(TemplateNode {
                    typ: TemplateNodeTyp::Statement(TemplateStatement::If {
                        condition,
                        then_branch,
                        else_branch: None,
                    }),
                    pos: self.range_to_position(start_tok.start, end_tok.end),
                })
            }
            tok => Err(self.error(
                TemplateErrorMsg::UnexpectedTokenOptions(tok, vec![Else, EndIf]),
                self.span_to_position(next_tok.span().clone()),
            ))?,
        }
    }

    fn parse_for(&mut self) -> Result<TemplateNode, TemplateError> {
        use TemplateTokenTyp::*;
        let start_tok = self.consume(For)?;
        self.consume(Whitespace)?;

        let key_bind = self.consume(Identifier)?;
        let iter_bind = if self.stream.try_consume(Comma).is_some() {
            self.stream.try_consume(Whitespace);
            let value_bind = self.consume(Identifier)?;
            ForIterBind::Object((
                key_bind.to_str(self.input).to_string(),
                value_bind.to_str(self.input).to_string(),
            ))
        } else {
            ForIterBind::Simple(key_bind.to_str(self.input).to_string())
        };

        self.consume(Whitespace)?;
        self.consume(In)?;
        self.consume(Whitespace)?;

        // Self::show_next_n_tokens(tokens, 3);
        let iter_src = Box::new(self.parse_expression()?);

        // Self::show_next_n_tokens(tokens, 3);
        let body = self.parse_until(&[EndFor])?;

        let end_tok = self.consume(EndFor)?;

        Ok(TemplateNode {
            typ: TemplateNodeTyp::Statement(TemplateStatement::For {
                iter_bind,
                iter_src,
                body,
            }),
            pos: self.range_to_position(start_tok.start, end_tok.end),
        })
    }

    fn parse_block(&mut self) -> Result<TemplateNode, TemplateError> {
        use TemplateTokenTyp::*;

        let start_tok = self.consume(Block)?;
        self.consume(Whitespace)?;
        let ident_span = self.consume(Identifier)?;
        let ident = ident_span.to_str(self.input).to_string();

        let body = self.parse_until(&[EndBlock])?;
        let end_tok = self.consume(EndBlock)?;

        self.blocks.insert(ident.clone(), body.clone());

        Ok(TemplateNode {
            typ: TemplateNodeTyp::Statement(TemplateStatement::Block { ident, body }),
            pos: self.position_from_span(Span::from_double(start_tok.start, end_tok.end)),
        })
    }
    // parseBinOpp :: Int -> Parser Filter
    // parseBinOpp minPrecedence = do
    //   l <- parseFilterWithPostFix
    //   parseRest l
    //   where
    //     parseRest :: Filter -> Parser Filter
    //     parseRest l =
    //       do
    //         op <- parseOpp
    //         let precedence = operatorInfo op
    //         if precedence < minPrecedence
    //           then empty
    //           else do
    //             r <- parseBinOpp (precedence + 1)
    //             parseRest (BinOp l op r)
    //         <|> return l

    fn parse_expression(&mut self) -> Result<TemplateNode, TemplateError> {
        self.parse_binary_expression(0)
    }

    fn parse_binary_expression(
        &mut self,
        min_precedence: usize,
    ) -> Result<TemplateNode, TemplateError> {
        let primary = self.parse_primary()?;
        let mut left = self.parse_postfix(primary)?;

        self.stream.try_consume(TemplateTokenTyp::Whitespace);
        while let Some(next) = self.stream.peek()
            && let Some(op) = next.as_binary_operator()
        {
            let precedence = op.precedence();

            if precedence < min_precedence {
                break;
            }

            self.stream.next();
            self.stream.try_consume(TemplateTokenTyp::Whitespace);
            let right = self.parse_binary_expression(precedence + 1)?;

            let pos = self.range_to_position(
                left.pos.span.as_ref().unwrap().start,
                right.pos.span.as_ref().unwrap().end,
            );

            left = TemplateNode {
                typ: TemplateNodeTyp::Expr(TemplateExpr::BinaryOp {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                }),
                pos,
            };
        }
        Ok(left)
    }

    fn parse_primary(&mut self) -> Result<TemplateNode, TemplateError> {
        use TemplateTokenTyp::*;
        let token = self.stream.peek();
        match token.map(TemplateToken::typ) {
            Some(Identifier) => self.parse_var(),
            Some(Number) => self.parse_number(),
            Some(Literal) => self.parse_literal(),
            Some(typ) => Err(self.error(
                TemplateErrorMsg::UnexpectedTokenOptions(typ, vec![Identifier, Number, Literal]),
                self.position_from_span(token.unwrap().clone().span_owned()),
            )),
            None => Err(TemplateError::new(
                TemplateErrorMsg::UnexpectedEOF,
                self.position_at_eof(),
            )),
        }
    }

    fn parse_postfix(&mut self, mut parent: TemplateNode) -> Result<TemplateNode, TemplateError> {
        loop {
            parent = match self.stream.peek().map(TemplateToken::typ) {
                Some(TemplateTokenTyp::BracketOpen) => self.parse_index_or_range(parent)?,
                Some(TemplateTokenTyp::Dot) => self.parse_field_access(parent)?,
                Some(TemplateTokenTyp::ParensOpen) => self.parse_function(parent)?,
                _ => break,
            };
        }
        Ok(parent)
    }

    fn parse_var(&mut self) -> Result<TemplateNode, TemplateError> {
        let ident_span = self.consume(TemplateTokenTyp::Identifier)?;
        let ident_str = ident_span.to_str(self.input).to_string();

        let node = match ident_str.as_ref() {
            "true" => TemplateNode {
                typ: TemplateNodeTyp::Expr(TemplateExpr::Bool(true)),
                pos: self.position_from_span(ident_span),
            },
            "false" => TemplateNode {
                typ: TemplateNodeTyp::Expr(TemplateExpr::Bool(false)),
                pos: self.position_from_span(ident_span),
            },
            _ => TemplateNode {
                typ: TemplateNodeTyp::Expr(TemplateExpr::Variable(ident_str)),
                pos: self.position_from_span(ident_span),
            },
        };

        Ok(node)
    }

    fn parse_function(&mut self, callee: TemplateNode) -> Result<TemplateNode, TemplateError> {
        let pos = callee.pos.clone();

        let TemplateNodeTyp::Expr(TemplateExpr::Variable(name)) = callee.typ else {
            todo!()
        };

        let Some(name) = BuildInFunction::parse(&name) else {
            Err(self.error(
                TemplateErrorMsg::BuildInFunctionNotFound(name),
                self.position_from_span(pos.span.expect("I think")),
            ))?
        };

        self.consume(TemplateTokenTyp::ParensOpen)?;

        let mut args = Vec::new();

        while let Some(tok) = self.stream.peek()
            && tok.typ() != TemplateTokenTyp::ParensClose
        {
            args.push(self.parse_expression()?);
            self.stream.try_consume(TemplateTokenTyp::Whitespace);
            if let Some(tok) = self.stream.peek()
                && tok.typ() == TemplateTokenTyp::Comma
            {
                self.consume(TemplateTokenTyp::Comma)?;
                self.stream.try_consume(TemplateTokenTyp::Whitespace);
            } else {
                break;
            }
        }

        let last_tok = self.consume(TemplateTokenTyp::ParensClose)?;

        if name.arity() != args.len() {
            Err(self.error(
                TemplateErrorMsg::ArityError(name.arity(), args.len()),
                self.span_to_position(Span::from_double(
                    pos.span.expect("todo").start,
                    last_tok.end,
                )),
            ))
        } else {
            Ok(TemplateNode {
                typ: TemplateNodeTyp::Expr(TemplateExpr::Function { name, args }),
                pos,
            })
        }
    }

    fn parse_field_access(&mut self, parent: TemplateNode) -> Result<TemplateNode, TemplateError> {
        self.consume(TemplateTokenTyp::Dot)?;

        let name_span = self.consume(TemplateTokenTyp::Identifier)?;
        let name = name_span.to_str(self.input).to_owned();

        let parent_span = parent.pos.span.clone().expect("invariant"); // TODO remove clone
        let parent_name = parent_span.to_str(self.input).to_string();

        let pos = self.position_from_span(Span::from_double(parent_span.start, name_span.end));

        let optional = self
            .stream
            .try_consume(TemplateTokenTyp::QuestionMark)
            .is_some();

        Ok(TemplateNode {
            typ: TemplateNodeTyp::Expr(TemplateExpr::Field {
                parent: Box::new(parent),
                parent_name,
                name,
                optional,
            }),
            pos,
        })
    }

    fn parse_index_or_range(
        &mut self,
        parent: TemplateNode,
    ) -> Result<TemplateNode, TemplateError> {
        self.consume(TemplateTokenTyp::BracketOpen)?;

        if let Some(tok) = self.stream.peek().map(TemplateToken::typ)
            && tok == TemplateTokenTyp::Range
        {
            return self.parse_range(parent, None);
        }

        let start = self.parse_expression()?;

        match self.stream.peek().map(TemplateToken::typ) {
            Some(TemplateTokenTyp::Range) => self.parse_range(parent, Some(start)),
            Some(TemplateTokenTyp::BracketClose) => self.parse_index(parent, start),
            _ => {
                let token = self.stream.peek().unwrap();

                Err(self.error(
                    TemplateErrorMsg::DidNotExpectToken(token.typ()),
                    self.span_to_position(token.span().clone()),
                ))
            }
        }
    }

    fn parse_index(
        &mut self,
        parent: TemplateNode,
        index: TemplateNode,
    ) -> Result<TemplateNode, TemplateError> {
        let end = self.consume(TemplateTokenTyp::BracketClose)?;

        let pos = self.range_to_position(parent.pos.span.as_ref().unwrap().start, end.end);

        Ok(TemplateNode {
            typ: TemplateNodeTyp::Expr(TemplateExpr::Index {
                parent: Box::new(parent),
                var: Box::new(index),
            }),
            pos,
        })
    }

    fn parse_range(
        &mut self,
        parent: TemplateNode,
        start: Option<TemplateNode>,
    ) -> Result<TemplateNode, TemplateError> {
        self.consume(TemplateTokenTyp::Range)?;

        let end_expr = if let Ok(expr) = self.parse_expression() {
            Some(Box::from(expr))
        } else {
            None
        };
        let end = self.consume(TemplateTokenTyp::BracketClose)?;

        let pos = self.range_to_position(parent.pos.span.as_ref().unwrap().start, end.end);

        Ok(TemplateNode {
            typ: TemplateNodeTyp::Expr(TemplateExpr::Range {
                parent: Box::new(parent),
                start: start.map(Box::new),
                end: end_expr,
            }),
            pos,
        })
    }

    fn parse_number(&mut self) -> Result<TemplateNode, TemplateError> {
        let span = self.consume(TemplateTokenTyp::Number)?;
        let text = span.to_str(self.input);

        let number = text.parse::<i64>().expect("todo");
        Ok(TemplateNode {
            typ: TemplateNodeTyp::Expr(TemplateExpr::Number(number)),
            pos: self.position_from_span(span),
        })
    }

    fn parse_literal(&mut self) -> Result<TemplateNode, TemplateError> {
        let span = self.consume(TemplateTokenTyp::Literal)?;
        let span_str = span.to_str(self.input);
        // println!("test {span_str}");

        Ok(TemplateNode {
            typ: TemplateNodeTyp::Expr(TemplateExpr::Literal(span_str.to_owned())),
            pos: self.position_from_span(span),
        })
    }

    //     fn parse_date(&mut self) -> Result<TemplateNode, TemplateError> {
    //         let start_tok = self.consume(TemplateTokenTyp::Date)?;
    //         self.consume(Whitespace)?;
    //
    //         let node = Box::new(self.parse_expression()?);
    //
    //         self.consume(Whitespace)?;
    //         let format_span = self.consume(Literal)?;
    //         let format_str = format_span.to_str(self.input);
    //
    //         let Some(format) = DateFormat::parse(format_str) else {
    //             return Err(self.error(
    //                 TemplateErrorMsg::UnknownDateFormat(format_str.to_string()),
    //                 self.range_to_position(format_span.start, format_span.end),
    //             ));
    //         };
    //
    //         Ok(TemplateNode {
    //             typ: TemplateNodeTyp::Expr(TemplateExpr::Date {
    //                 date_var: node,
    //                 format,
    //             }),
    //             pos: self.range_to_position(start_tok.start - 1, format_span.end),
    //         })
    //     }
}
