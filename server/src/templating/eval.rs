use std::{borrow::Cow, cmp::Ordering, collections::HashMap};

use crate::runtime::{
    misc::date::DateFormat,
    templating::{
        context::TemplateContext,
        error::{TemplateError, TemplateErrorMsg},
        lexer::TemplatePosData,
        parser::{
            BinaryOperator, BuildInFunction, TemplateExpr, TemplateNode, TemplateNodeTyp,
            UnaryOperator,
        },
        render::Template,
        values::{TemplateValue, TemplateValueKind, ToTemplateValue},
    },
};

impl Template {
    pub fn eval<'a>(
        node: &'a TemplateNode,
        context: &'a dyn TemplateContext,
        blocks: &HashMap<String, Vec<TemplateNode>>,
    ) -> Result<Cow<'a, TemplateValue>, TemplateError> {
        use TemplateExpr::*;
        let TemplateNodeTyp::Expr(expr) = &node.typ else {
            unreachable!("Statements cannot be evaluated as expressions")
        };

        match &expr {
            BinaryOp { op, left, right } => {
                Self::eval_binary(op, left, right, node.pos.clone(), context, blocks) // TODO remove parent pos clone
            }
            UnaryOp { op, operand } => Self::eval_unary(op, operand, context, blocks),
            Variable(var) => {
                match context.lookup(var) {
                    Some(var) => Ok(Cow::Borrowed(var)), // TODO remove clone
                    None => {
                        let mut pos = node.pos.clone();

                        if let Some(span) = &mut pos.span {
                            span.end = span.start + var.len();
                        }

                        Err(TemplateError::new(
                            TemplateErrorMsg::VariableNotFound(var.clone()),
                            pos,
                        ))
                    }
                }
            }

            Field {
                parent,
                name,
                parent_name,
                optional,
            } => match Self::eval(parent, context, blocks)? {
                Cow::Borrowed(TemplateValue::Object(obj)) => {
                    if let Some(value) = obj.get(name) {
                        Ok(Cow::Borrowed(value))
                    } else if *optional {
                        Ok(Cow::Owned(TemplateValue::Null))
                    } else {
                        Err(TemplateError::new(
                            TemplateErrorMsg::FieldNotFoundOnVariable(
                                name.clone(),
                                parent_name.clone(),
                            ),
                            node.pos.clone(),
                        ))
                    }
                }
                Cow::Owned(TemplateValue::Object(mut obj)) => {
                    if let Some(value) = obj.remove(name) {
                        Ok(Cow::Owned(value))
                    } else if *optional {
                        Ok(Cow::Owned(TemplateValue::Null))
                    } else {
                        Err(TemplateError::new(
                            TemplateErrorMsg::FieldNotFoundOnVariable(
                                name.clone(),
                                parent_name.clone(),
                            ),
                            node.pos.clone(),
                        ))
                    }
                }
                null @ Cow::Borrowed(TemplateValue::Null)
                | null @ Cow::Owned(TemplateValue::Null) => Ok(null),
                _ => todo!(),
            },
            Index {
                parent,
                var: idx_var,
                optional,
            } => {
                let value = Self::eval(parent, context, blocks)?;
                let index = Self::eval(idx_var, context, blocks)?;

                match (value, index.as_ref()) {
                    (Cow::Borrowed(TemplateValue::List(list)), TemplateValue::Number(idx))
                        if *idx >= 0 && (*idx as usize) < list.len() =>
                    {
                        Ok(Cow::Borrowed(&list[*idx as usize]))
                    }
                    (Cow::Owned(TemplateValue::List(list)), TemplateValue::Number(idx))
                        if *idx >= 0 && (*idx as usize) < list.len() =>
                    {
                        Ok(Cow::Owned(list[*idx as usize].clone()))
                    }
                    (_, TemplateValue::Number(_)) if *optional => {
                        Ok(Cow::Owned(TemplateValue::Null))
                    }
                    (Cow::Borrowed(TemplateValue::List(list)), TemplateValue::Number(idx)) => {
                        Err(TemplateError::new(
                            TemplateErrorMsg::IndexNotInRange(*idx, list.len()),
                            idx_var.pos.clone(),
                        ))
                    }
                    (Cow::Owned(TemplateValue::List(list)), TemplateValue::Number(idx)) => {
                        Err(TemplateError::new(
                            TemplateErrorMsg::IndexNotInRange(*idx, list.len()),
                            idx_var.pos.clone(),
                        ))
                    }
                    (value, index) => Err(TemplateError::new(
                        TemplateErrorMsg::CanNotIndex(value.as_ref().kind(), index.kind()),
                        node.pos.clone(),
                    )),
                }
            }
            Range { parent, start, end } => {
                let list = Self::eval(parent, context, blocks)?;

                let TemplateValue::List(list_val) = list.as_ref() else {
                    Err(TemplateError::new(
                        TemplateErrorMsg::CantIndexNonList(list.kind()),
                        parent.pos.clone(),
                    ))?
                };

                let start = if let Some(start) = start {
                    let eval = Self::eval(start, context, blocks)?;
                    if let TemplateValue::Number(start) = eval.as_ref() {
                        *start
                    } else {
                        Err(TemplateError::new(
                            TemplateErrorMsg::CanNotIndex(list.kind(), eval.kind()),
                            parent.pos.clone(),
                        ))?
                    }
                } else {
                    0
                };

                let end = if let Some(end) = end {
                    if let TemplateValue::Number(end) = Self::eval(end, context, blocks)?.as_ref() {
                        *end
                    } else {
                        todo!()
                    }
                } else {
                    list_val.len() as i64
                };

                if start >= 0 && end <= list_val.len() as i64 && start <= end {
                    Ok(Cow::Owned(TemplateValue::List(
                        list_val[start as usize..end as usize].to_vec(),
                    ))) //TODO change
                } else {
                    todo!("range error")
                }
            }

            Number(number) => Ok(Cow::Owned(TemplateValue::Number(*number))),
            Bool(bool) => Ok(Cow::Owned(TemplateValue::Bool(*bool))),
            Literal(text) => Ok(Cow::Owned(text.as_str().to_template_value())),
            Function { name, args } => Self::eval_buildin_function(name, args, context, blocks),
        }
    }

    pub fn eval_buildin_function<'a>(
        name: &BuildInFunction,
        args: &Vec<TemplateNode>,
        context: &'a dyn TemplateContext,
        blocks: &HashMap<String, Vec<TemplateNode>>,
    ) -> Result<Cow<'a, TemplateValue>, TemplateError> {
        match (name, args.as_slice()) {
            (date_fn @ BuildInFunction::DateString, [date_var_node, format_str_node])
            | (date_fn @ BuildInFunction::DateNumber, [date_var_node, format_str_node]) => {
                let date_var = Self::eval(date_var_node, context, blocks)?;
                let format = Self::eval(format_str_node, context, blocks)?;

                let date = match date_var.as_ref() {
                    TemplateValue::Date(date) => date,
                    TemplateValue::Null => return Ok(Cow::Owned(TemplateValue::Null)),
                    value => {
                        return Err(TemplateError::new(
                            TemplateErrorMsg::UnexpectedTemplateValueType(
                                TemplateValueKind::Date,
                                value.kind(),
                            ),
                            date_var_node.pos.clone(),
                        ));
                    }
                };

                let format_str = match format.as_ref() {
                    TemplateValue::Text(format_str) => format_str,
                    value => {
                        return Err(TemplateError::new(
                            TemplateErrorMsg::UnexpectedTemplateValueType(
                                TemplateValueKind::Text,
                                value.kind(),
                            ),
                            date_var_node.pos.clone(),
                        ));
                    }
                };

                let Some(date_format) = DateFormat::parse(format_str) else {
                    return Err(TemplateError::new(
                        TemplateErrorMsg::UnknownDateFormat(format_str.to_string()),
                        format_str_node.pos.clone(),
                    ));
                };

                match date_fn {
                    BuildInFunction::DateString => {
                        Ok(Cow::Owned(date.format(&date_format).to_template_value()))
                    }
                    BuildInFunction::DateNumber => {
                        if let Some(date_num) = date.get_numeric(&date_format) {
                            Ok(Cow::Owned(TemplateValue::Number(date_num)))
                        } else {
                            Err(TemplateError::new(
                                TemplateErrorMsg::NonNumericDateFormatForDateNum(
                                    format_str.to_string(),
                                ),
                                format_str_node.pos.clone(),
                            ))
                        }
                    }
                    _ => unreachable!(),
                }
            }
            (BuildInFunction::Len, [list]) => match Self::eval(list, context, blocks)?.as_ref() {
                TemplateValue::List(list) => {
                    Ok(Cow::Owned(TemplateValue::Number(list.len() as i64)))
                }
                other => Err(TemplateError::new(
                    TemplateErrorMsg::ArgumentOfWrongType(TemplateValueKind::List, other.kind(), 1),
                    list.pos.clone(),
                ))?,
            },
            (BuildInFunction::Sort, [obj_node, attr_node]) => {
                let eval = Self::eval(obj_node, context, blocks)?;
                let TemplateValue::Object(obj) = eval.as_ref() else {
                    todo!()
                };
                let eval = Self::eval(attr_node, context, blocks)?;

                let TemplateValue::Text(attr) = eval.as_ref() else {
                    todo!()
                };

                let mut sorted: Vec<_> = obj.iter().collect();

                sorted.sort_by(|(_k_a, v_a), (_k_b, _v_b)| {
                    let TemplateValue::Object(obj_a) = v_a else {
                        todo!()
                    };
                    let TemplateValue::Object(obj_b) = v_a else {
                        todo!()
                    };

                    let Some(attr_a) = obj_a.get(attr.as_ref()) else {
                        todo!()
                    };

                    let Some(attr_b) = obj_b.get(attr.as_ref()) else {
                        todo!()
                    };

                    match attr_a.cmp(attr_b, &attr_node.pos) {
                        Ok(ordering) => ordering,
                        Err(_e) => {
                            // error = Some(e);
                            Ordering::Equal
                        }
                    }
                });

                let res = sorted
                    .iter()
                    .cloned()
                    .map(|(_, value)| value.clone())
                    .collect();

                Ok(Cow::Owned(TemplateValue::List(res)))
            }
            _ => unreachable!(),
        }
    }

    pub fn eval_unary<'a>(
        op: &UnaryOperator,
        expr: &TemplateNode,
        context: &'a dyn TemplateContext,
        blocks: &HashMap<String, Vec<TemplateNode>>,
    ) -> Result<Cow<'a, TemplateValue>, TemplateError> {
        match (op, Self::eval(expr, context, blocks)?.as_ref()) {
            (UnaryOperator::Not, TemplateValue::Bool(bool)) => {
                Ok(Cow::Owned(TemplateValue::Bool(!bool)))
            }
            _ => todo!(),
        }
    }

    pub fn eval_binary<'a>(
        op: &BinaryOperator,
        left: &TemplateNode,
        right: &TemplateNode,
        parent_pos: TemplatePosData,
        context: &'a dyn TemplateContext,
        blocks: &HashMap<String, Vec<TemplateNode>>,
    ) -> Result<Cow<'a, TemplateValue>, TemplateError> {
        use BinaryOperator::*;
        use TemplateValue::*;

        match (
            Self::eval(left, context, blocks)?.as_ref(),
            op,
            Self::eval(right, context, blocks)?.as_ref(),
        ) {
            (Bool(left), Equal, Bool(right)) => Ok(Cow::Owned(Bool(left == right))),
            (Text(left), Equal, Text(right)) => Ok(Cow::Owned(Bool(left == right))),
            (Text(left), NotEqual, Text(right)) => Ok(Cow::Owned(Bool(left != right))),
            (Number(left), Modulo, Number(right)) => {
                Ok(Cow::Owned(Number(left.rem_euclid(*right))))
            }

            (left, op, right) => Err(TemplateError::new(
                TemplateErrorMsg::BinaryOpNotImplemented(left.kind(), op.clone(), right.kind()),
                parent_pos,
            )),
        }
    }

    pub fn eval_bool(
        expr: &TemplateNode,
        context: &dyn TemplateContext,
        blocks: &HashMap<String, Vec<TemplateNode>>,
    ) -> Result<bool, TemplateError> {
        use TemplateValue::*;

        match Self::eval(expr, context, blocks)?.as_ref() {
            Bool(cond) => Ok(*cond),
            List(template_values) => Ok(!template_values.is_empty()),
            Text(text) => Ok(!text.is_empty()),
            Object(obj) => Ok(!obj.is_empty()),
            Null => Ok(false),
            res => Err(TemplateError::new(
                TemplateErrorMsg::ExpectTruthyFound(res.kind()),
                expr.pos.clone(),
            )),
        }
    }
}
