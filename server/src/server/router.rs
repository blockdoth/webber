use std::collections::HashMap;
use std::fmt::Debug;
use std::{hash_map, vec};

use crate::API_DYN_LIB_PATH;
use crate::runtime::assets::asset::{AssetData, AssetDataRef};
use crate::runtime::assets::content::Content;
use crate::runtime::config::config::{Config, DynamicRouteConfig, StaticRouteConfig};
use crate::runtime::db::db::Db;
use crate::runtime::metrics::metrics::Metrics;
use crate::runtime::server::error::{HttpResponseCode, HttpServerError};
use crate::runtime::server::server::HttpRequestHeader;
use crate::runtime::server::services::api::{Api, ApiContext};
use crate::runtime::server::services::ratelimiter::RateLimiter;
use crate::runtime::server::string_cache::{InternedString, StringCache};
use crate::runtime::templating::context::{Context, LocalContext, TemplateContext};
use crate::runtime::templating::error::TemplateError;
use crate::runtime::templating::render::Template;
use crate::runtime::templating::values::{TemplateValue, ToTemplateValue};

// === Router ===

#[derive(Debug)]
pub struct DynamicRoute {
    pub page_var_name: String,
    pub page_var_key: String,
    pub list_var_name: String,
    pub template_path: String,
    pub slug: String,
}

#[derive(Debug, Clone)]
pub struct StaticRoute {
    pub path: String,
    pub hidden: bool,
}

type ResolvedTemplate<'b> = Result<
    (
        &'b Result<Template, TemplateError>,
        Option<&'b Result<Template, TemplateError>>,
    ),
    HttpServerError,
>;

impl StaticRoute {
    pub fn new(path: String, hidden: bool) -> Self {
        Self { path, hidden }
    }
}

#[derive(Debug)]
pub struct Router<'a> {
    pub content: Content,
    pub context: Context,
    pub db: &'a mut Db,
    pub static_routes: HashMap<InternedString, StaticRoute>,
    pub dynamic_routes: HashMap<InternedString, DynamicRoute>,
    pub rate_limiter: RateLimiter,

    pub fallback: Option<String>,
    pub error_page: Option<String>,
    pub rss_template: Option<String>,

    pub asset_path: String,
    pub template_path: String,
    pub generated_path: String,
    pub api_lib_path: String,

    pub api: Api,
    pub string_cache: StringCache,
}

impl<'a> Router<'a> {
    pub fn from_config(config: Config, content: Content, context: Context, db: &'a mut Db) -> Self {
        let mut router = Router {
            content,
            context,
            db,
            static_routes: HashMap::new(),
            dynamic_routes: HashMap::new(),
            rate_limiter: RateLimiter::from_config(&config),
            fallback: config.fallback_route,
            error_page: None,
            rss_template: None,
            asset_path: config.assets_path,
            template_path: config.templates_path,
            generated_path: config.generated_path,
            api_lib_path: config.api_lib_path,
            api: Api::new(API_DYN_LIB_PATH, 0),
            string_cache: StringCache::new(),
        };

        for (route, static_route_config) in config.static_routes {
            let path: InternedString = router.string_cache.intern(&route);
            router = router.route_static_page(path, static_route_config);
        }

        for (route, dyn_route_config) in config.dynamic_routes {
            let path: InternedString = router.string_cache.intern(&route);
            router = router.route_dynamic_pages(path, dyn_route_config);
        }

        if let Some(error) = config.error_template {
            router = router.error_page(error)
        };
        if let Some(rss) = config.rss_template {
            router = router.rss(rss)
        };

        router
    }

    pub fn add_to_static_pages(context: &mut Context, obj: TemplateValue) {
        if let Some(pages) = context.lookup_mut("pages_static") {
            match pages {
                TemplateValue::List(list) => list.push(obj),
                _ => panic!("\"pages_static\" overwrote by wrong type"),
            }
        } else {
            context.insert_global("pages_static", vec![obj]);
        }
    }

    pub fn route_static_page(
        mut self,
        path: InternedString,
        static_route_config: StaticRouteConfig,
    ) -> Self {
        let route = StaticRoute::new(static_route_config.path, false);
        let name = path.split('/').next_back().expect("valid path");

        let obj = hash_map! {
          "url".to_string() => path.to_string().to_template_value(),
          "hidden".to_string() => route.hidden.to_template_value(),
          "name".to_string() => name.to_string().to_template_value(),
        };

        Self::add_to_static_pages(&mut self.context, obj.to_template_value());

        self.static_routes.insert(path.clone(), route);

        self.rate_limiter
            .insert_path_limit(path, static_route_config.rate_limit);

        self
    }
    // list_var_name: &str,
    // page_var_name: &str,
    // base_template_path: &str,
    pub fn route_dynamic_pages(
        mut self,
        path: InternedString,
        dyn_route_config: DynamicRouteConfig,
    ) -> Self {
        let DynamicRouteConfig {
            template,
            context_var,
            bind,
            rate_limit,
        } = dyn_route_config;

        let template_value = self
            .context
            .lookup(&context_var)
            .unwrap_or_else(|| panic!("Failed to find var {} in context", context_var))
            .clone();

        let page_object = match template_value {
            TemplateValue::Object(object) => object,
            _ => {
                todo!("dynamic page source must be a object, got {template_value:?}");
            }
        };

        for (key, page) in page_object {
            if let TemplateValue::Object(ref object) = page
                && let Some(TemplateValue::Text(slug)) = object.get("slug")
            {
                let url = self.string_cache.intern(&format!("{path}/{slug}"));

                let dyn_route = DynamicRoute {
                    page_var_name: bind.to_owned(),
                    page_var_key: key,
                    list_var_name: context_var.to_owned(),
                    template_path: template.to_owned(),
                    slug: slug.to_string(),
                };

                self.dynamic_routes.insert(url.clone(), dyn_route);
                self.rate_limiter.insert_path_limit(url, rate_limit.clone());
            }
        }

        self
    }

    pub fn error_page(mut self, template: String) -> Self {
        match self.content.templates.get(&template) {
            None => panic!("Error template page: \"{template}\" must be in the templates"),
            Some(Err(err)) => {
                panic!(
                    "Error template page: \"{template}\" has a render or parsing error: {err:#?}"
                )
            }
            Some(Ok(_)) => self.error_page = Some(template.to_owned()),
        }
        self
    }

    pub fn rss(mut self, template: String) -> Self {
        match self.content.templates.get(&template) {
            None => {
                let keys = self.content.templates.keys();
                panic!("RSS template page: \"{template}\" must be in the templates {keys:?}")
            }
            Some(Err(err)) => {
                panic!("RSS template page: \"{template}\" has a render or parsing error: {err:#?}")
            }
            Some(Ok(_)) => self.rss_template = Some(template.to_owned()),
        }
        self.static_routes.insert(
            self.string_cache.intern("/rss"),
            StaticRoute::new(template, false),
        );

        let obj = TemplateValue::Object(hash_map! {
          "url".to_string() => TemplateValue::Text("/rss".to_string()),
          "name".to_string() => TemplateValue::Text("rss".to_string()),
        });

        Self::add_to_static_pages(&mut self.context, obj);

        self
    }

    pub fn serve_page(
        &self,
        header: &HttpRequestHeader,
        _body: AssetData,
        render_buffer: &'a mut String,
        template_cache: &'a mut HashMap<String, String>,
        string_cache: &StringCache,
        _metrics: &mut Metrics,
    ) -> Result<AssetDataRef<'a>, HttpServerError> {
        let interned_path = match string_cache.get(header.path) {
            Some(str) => str,
            None if let Some(fallback) = &self.fallback => {
                return Err(HttpServerError::Redirect(fallback.to_string()));
            }
            _ => return Ok(AssetDataRef::Text(HttpResponseCode::NotFound.status_line())),
        };

        match self.static_routes.get(&interned_path) {
            Some(route) => {
                let (template, parent) = self.resolve_template(&route.path)?;
                match header.path {
                    "/stats" => {
                        let stats = self
                            .db
                            .load_stats()
                            .expect("TOPO improve error handeling to make this work")
                            .to_template_value();
                        let local_context = LocalContext::new(&self.context, "stats", &stats);

                        let page = Self::render_template(
                            template,
                            parent,
                            &local_context,
                            render_buffer,
                            header.path,
                        )?;
                        Ok(AssetDataRef::Html(page))
                    }

                    _ => {
                        let page = Self::render_template_cacheable(
                            template,
                            parent,
                            &self.context,
                            render_buffer,
                            &route.path,
                            &route.path,
                            template_cache,
                        )?;
                        if header.path == "/rss" {
                            Ok(AssetDataRef::Text(page))
                        } else {
                            Ok(AssetDataRef::Html(page))
                        }
                    }
                }
            }
            None => match self.dynamic_routes.get(&interned_path) {
                Some(dyn_route) => {
                    let page_context_var = if let Some(TemplateValue::Object(posts)) =
                        self.context.lookup(&dyn_route.list_var_name)
                        && let Some(template_value) = posts.get(&dyn_route.page_var_key)
                    {
                        template_value
                    } else {
                        todo!("slug not found");
                    };
                    let local_context = LocalContext::new(
                        &self.context,
                        &dyn_route.page_var_name,
                        page_context_var,
                    );

                    let (template, parent) = self.resolve_template(&dyn_route.template_path)?;

                    let page = Self::render_template_cacheable(
                        template,
                        parent,
                        &local_context,
                        render_buffer,
                        &dyn_route.template_path,
                        &dyn_route.slug,
                        template_cache,
                    )?;
                    Ok(AssetDataRef::Html(page))
                }

                None if let Some(fallback) = &self.fallback => {
                    // println!("Path {} not found, redirecting to {fallback}", header.path);

                    Err(HttpServerError::Redirect(fallback.to_string()))
                }
                _ => Ok(AssetDataRef::Text(HttpResponseCode::NotFound.status_line())),
            },
        }
    }

    fn resolve_template<'b>(&'b self, path: &str) -> ResolvedTemplate<'b> {
        match self
            .content
            .templates
            .get(path)
            .ok_or(HttpServerError::NotFound)?
        {
            wrapped @ Ok(template) if let Some(parent) = &template.parent => {
                let parent = self
                    .content
                    .templates
                    .get(parent)
                    .ok_or(HttpServerError::NotFound)?;
                Ok((wrapped, Some(parent)))
            }
            template => Ok((template, None)),
        }
    }

    fn render_template_cacheable(
        template: &Result<Template, TemplateError>,
        parent_template: Option<&Result<Template, TemplateError>>,
        context: &dyn TemplateContext,
        render_buffer: &'a mut String,
        path: &str,
        slug: &str,
        path_cache: &'a mut HashMap<String, String>,
    ) -> Result<&'a str, TemplateError> {
        if !path_cache.contains_key(slug) {
            let rendered =
                Self::render_template(template, parent_template, context, render_buffer, path)?;
            path_cache.insert(slug.to_owned(), rendered.to_owned());
        }

        let (_, rendered) = path_cache
            .get_key_value(slug)
            .expect("value was just cached");

        Ok(rendered)
    }

    fn render_template(
        template: &Result<Template, TemplateError>,
        parent_template: Option<&Result<Template, TemplateError>>,
        context: &dyn TemplateContext,
        render_buffer: &'a mut String,
        url: &str,
    ) -> Result<&'a str, TemplateError> {
        let url = &url.to_string().to_template_value();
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

    pub fn serve_api(
        &self,
        header: &HttpRequestHeader,
        body: AssetData,
        metrics: &mut Metrics,
    ) -> Result<AssetData, HttpServerError> {
        self.api.handle_api(
            header,
            body,
            ApiContext {
                db: self.db,
                metrics,
            },
        )
    }
}
