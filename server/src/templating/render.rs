use std::collections::HashMap;
use std::fmt::Debug;
use std::fmt::Write as FmtWrite;

use std::fs;
use std::hash_map;
use std::path::Path;
use std::rc::Rc;
use std::time::SystemTime;

use crate::runtime::assets::content::Content;
use crate::runtime::metrics::metrics::Metrics;
use crate::runtime::server::cache::Cache;
use crate::runtime::server::error::HttpServerError;
use crate::runtime::templating::context::{LocalContext, TemplateContext};
use crate::runtime::templating::error::TemplateErrorMsg;
use crate::runtime::templating::parser::ForIterBind;
use crate::runtime::templating::parser::TemplateStatement;
use crate::runtime::templating::parser::{TemplateNode, TemplateNodeTyp, TemplateParser};
use crate::runtime::templating::values::TemplateValueKind;
use crate::runtime::templating::values::ToTemplateValue;
use crate::runtime::templating::{error::TemplateError, values::TemplateValue};

type ResolvedTemplate<'b> = Result<
    (
        &'b Result<Template, TemplateError>,
        Option<&'b Result<Template, TemplateError>>,
    ),
    HttpServerError,
>;

#[derive(Debug)]
pub struct Template {
    pub template: Vec<TemplateNode>,
    pub parent: Option<String>,
    pub blocks: HashMap<String, Vec<TemplateNode>>,
    pub origin_file: Rc<str>,
    pub last_modified: SystemTime,
    pub input: String,
    pub newlines: Vec<usize>,
}

impl Template {
    pub fn from_path<P: AsRef<Path> + Debug + Copy>(path: P) -> Result<Self, TemplateError> {
        let path_string = path.as_ref().to_string_lossy();

        let template_str = fs::read_to_string(path).expect("invariant");

        TemplateParser::parse(&template_str, &path_string)
    }

    pub fn render<'a>(
        &self,
        context: &dyn TemplateContext,
        render_buffer: &'a mut String,
    ) -> Result<&'a str, TemplateError> {
        render_buffer.clear();
        Self::render_helper(&self.template, context, &HashMap::new(), render_buffer)
            .map_err(|e| e.enhance_error(self, None))?;
        Ok(render_buffer)
    }

    pub fn render_with_parent<'a>(
        &self,
        context: &dyn TemplateContext,
        parent: &Template,
        render_buffer: &'a mut String,
    ) -> Result<&'a str, TemplateError> {
        render_buffer.clear();

        Self::render_helper(&parent.template, context, &self.blocks, render_buffer)
            .map_err(|e| e.enhance_error(self, Some(parent)))?;

        Ok(render_buffer)
    }

    fn render_helper(
        nodes: &Vec<TemplateNode>,
        context: &dyn TemplateContext,
        blocks: &HashMap<String, Vec<TemplateNode>>,
        out: &mut String,
    ) -> Result<(), TemplateError> {
        use TemplateValue::*;
        for node in nodes {
            let TemplateNodeTyp::Statement(statement) = &node.typ else {
                let value = Self::eval(node, context, blocks)?;
                write!(out, "{value}")?;
                continue;
            };

            match &statement {
                TemplateStatement::Html(text) => write!(out, "{text}")?,
                TemplateStatement::Block { ident, body } => {
                    if let Some(override_body) = blocks.get(ident) {
                        Self::render_helper(override_body, context, blocks, out)?
                    } else {
                        Self::render_helper(body, context, blocks, out)?
                    }
                }
                TemplateStatement::If {
                    condition,
                    then_branch,
                    else_branch,
                } => {
                    if Self::eval_bool(condition, context, blocks)? {
                        Self::render_helper(then_branch, context, blocks, out)?
                    } else if let Some(else_branch) = else_branch {
                        Self::render_helper(else_branch, context, blocks, out)?
                    }
                }
                TemplateStatement::For {
                    iter_bind,
                    iter_src,
                    body,
                } => {
                    // Todo remove clone
                    match (Self::eval(iter_src, context, blocks)?.as_ref(), iter_bind) {
                        (List(iter), ForIterBind::Simple(iter_bind)) => {
                            for it in iter.iter() {
                                let child_context = LocalContext::new(context, iter_bind, it);

                                Self::render_helper(body, &child_context, blocks, out)?;
                            }
                        }
                        (List(_), ForIterBind::Object(_)) => {
                            return Err(TemplateError::new(
                                TemplateErrorMsg::WrongIterBindForList,
                                node.pos.clone(),
                            ));
                        }

                        (Object(iter), ForIterBind::Object((key_bind, iter_bind))) => {
                            let mut sorted: Vec<(&String, &TemplateValue)> = iter.iter().collect();
                            sorted.sort_unstable_by_key(|(key, _)| *key);
                            for (key, bind) in sorted.into_iter() {
                                let key = key.to_template_value();
                                let child_context = LocalContext::new(context, key_bind, &key);
                                let child_context =
                                    LocalContext::new(&child_context, iter_bind, bind);

                                Self::render_helper(body, &child_context, blocks, out)?;
                            }
                        }

                        (Object(iter), ForIterBind::Simple(iter_bind)) => {
                            let mut sorted: Vec<(&String, &TemplateValue)> = iter.iter().collect();
                            sorted.sort_unstable_by_key(|(key, _)| *key);
                            for (key, bind) in sorted.into_iter() {
                                let key = key.to_template_value();
                                let object = TemplateValue::Object(hash_map! {
                                    "key".to_string() => key,
                                    "value".to_string() => bind.clone(), // Todo remove clone
                                });

                                let child_context = LocalContext::new(context, iter_bind, &object);

                                Self::render_helper(body, &child_context, blocks, out)?;
                            }
                        }

                        (other, _) => {
                            return Err(TemplateError::new(
                                TemplateErrorMsg::TemplateValueNotOfExptectedType(
                                    other.kind(),
                                    TemplateValueKind::List,
                                ),
                                node.pos.clone(),
                            ));
                        }
                    }
                }
                TemplateStatement::Assingment { name, value, rest } => {
                    let eval = Self::eval(value, context, blocks)?;
                    let new_context = LocalContext::new(context, name, eval.as_ref());
                    Self::render_helper(rest, &new_context, blocks, out)?;
                }
            };
        }

        Ok(())
    }

    pub fn resolve_template<'b>(content: &'b mut Content, path: &str) -> ResolvedTemplate<'b> {
        match content
            .templates
            .get(path)
            .ok_or(HttpServerError::NotFound)?
        {
            wrapped @ Ok(template) if let Some(parent) = &template.parent => {
                let parent = content
                    .templates
                    .get(parent)
                    .ok_or(HttpServerError::NotFound)?;
                Ok((wrapped, Some(parent)))
            }
            template => Ok((template, None)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_template_cacheable<'b>(
        template: &Result<Template, TemplateError>,
        parent_template: Option<&Result<Template, TemplateError>>,
        context: &dyn TemplateContext,
        render_buffer: &'b mut String,
        path: &str,
        slug: &str,
        cache: &'b mut Cache,
        metrics: &mut Metrics,
    ) -> Result<&'b str, TemplateError> {
        if cache.template_cache.contains_key(slug) {
            metrics.rendering.template_cache_hits.inc();
            let (_, rendered) = cache
                .template_cache
                .get_key_value(slug)
                .expect("value was just cached");
            Ok(rendered)
        } else {
            metrics.rendering.template_cache_misses.inc();
            let render_start = std::time::Instant::now();
            let rendered =
                Self::render_template(template, parent_template, context, render_buffer, path)?;
            metrics
                .rendering
                .render_duration
                .observe(render_start.elapsed());
            cache
                .template_cache
                .insert(slug.to_owned(), rendered.to_owned());
            Ok(rendered)
        }
    }

    pub fn render_template<'b>(
        template: &Result<Template, TemplateError>,
        parent_template: Option<&Result<Template, TemplateError>>,
        context: &dyn TemplateContext,
        render_buffer: &'b mut String,
        url: &str,
    ) -> Result<&'b str, TemplateError> {
        let url = &url.to_template_value();
        let context = LocalContext::new(context, "current_page_url", url);

        match template {
            Ok(template) if let Some(parent_template) = parent_template => match parent_template {
                Ok(parent_template) => {
                    template.render_with_parent(&context, parent_template, render_buffer)
                }
                Err(err) => Err(err.clone().enhance_error(template, None)),
            },

            Ok(template) => template.render(&context, render_buffer),
            Err(template_error) => Err(template_error.clone()),
        }
    }
}
