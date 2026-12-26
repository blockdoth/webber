use std::collections::HashMap;
use std::fmt::Debug;
use std::{hash_map, vec};

use crate::runtime::config::config::{Config, DynamicRouteConfig, StaticRouteConfig};
use crate::runtime::server::cache::{Cache, InternedString};

use crate::runtime::server::services::ratelimiter::RateLimiter;
use crate::runtime::server::state::State;
use crate::runtime::templating::context::{Context, TemplateContext};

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

impl StaticRoute {
    pub fn new(path: String, hidden: bool) -> Self {
        Self { path, hidden }
    }
}

#[derive(Debug)]
pub struct Router {
    pub static_routes: HashMap<InternedString, StaticRoute>,
    pub dynamic_routes: HashMap<InternedString, DynamicRoute>,

    pub fallback: Option<String>,
    pub error_page: Option<String>,
    pub rss_template: Option<String>,

    pub asset_path: String,
    pub template_path: String,
    pub generated_path: String,
    pub api_lib_path: String,
}

impl Router {
    pub fn new(
        config: Config,
        cache: &mut Cache,
        state: &mut State,
        rate_limiter: &mut RateLimiter,
    ) -> Self {
        let mut router = Router {
            static_routes: HashMap::new(),
            dynamic_routes: HashMap::new(),
            fallback: config.fallback_route,
            error_page: None,
            rss_template: None,
            asset_path: config.assets_path,
            template_path: config.templates_path,
            generated_path: config.generated_path,
            api_lib_path: config.api_lib_path,
        };

        for (route, static_route_config) in config.static_routes {
            let path: InternedString = cache.string_cache.intern(&route);
            router = router.route_static_page(path, static_route_config, state, rate_limiter);
        }

        for (route, dyn_route_config) in config.dynamic_routes {
            let path: InternedString = cache.string_cache.intern(&route);
            router = router.route_dynamic_pages(path, dyn_route_config, state, cache, rate_limiter);
        }

        if let Some(error) = config.error_template {
            router = router.error_page(error, state)
        };
        if let Some(rss) = config.rss_template {
            router = router.rss(rss, state, cache)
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
        state: &mut State,
        rate_limiter: &mut RateLimiter,
    ) -> Self {
        let route = StaticRoute::new(static_route_config.path, false);
        let name = path.split('/').next_back().expect("valid path");

        let obj = hash_map! {
          "url".to_string() => path.to_string().to_template_value(),
          "hidden".to_string() => route.hidden.to_template_value(),
          "name".to_string() => name.to_string().to_template_value(),
        };

        Self::add_to_static_pages(&mut state.context, obj.to_template_value());

        self.static_routes.insert(path.clone(), route);

        rate_limiter.insert_path_limit(path, static_route_config.rate_limit);

        self
    }

    pub fn route_dynamic_pages(
        mut self,
        path: InternedString,
        dyn_route_config: DynamicRouteConfig,
        state: &mut State,
        cache: &mut Cache,
        rate_limiter: &mut RateLimiter,
    ) -> Self {
        let DynamicRouteConfig {
            template,
            context_var,
            bind,
            rate_limit,
        } = dyn_route_config;

        let template_value = state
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
                let url = cache.string_cache.intern(&format!("{path}/{slug}"));

                let dyn_route = DynamicRoute {
                    page_var_name: bind.to_owned(),
                    page_var_key: key,
                    list_var_name: context_var.to_owned(),
                    template_path: template.to_owned(),
                    slug: slug.to_string(),
                };

                self.dynamic_routes.insert(url.clone(), dyn_route);
                rate_limiter.insert_path_limit(url, rate_limit.clone());
            }
        }

        self
    }

    pub fn error_page(mut self, template: String, state: &mut State) -> Self {
        match state.content.templates.get(&template) {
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

    pub fn rss(mut self, template: String, state: &mut State, cache: &mut Cache) -> Self {
        match state.content.templates.get(&template) {
            None => {
                let keys = state.content.templates.keys();
                panic!("RSS template page: \"{template}\" must be in the templates {keys:?}")
            }
            Some(Err(err)) => {
                panic!("RSS template page: \"{template}\" has a render or parsing error: {err:#?}")
            }
            Some(Ok(_)) => self.rss_template = Some(template.to_owned()),
        }
        self.static_routes.insert(
            cache.string_cache.intern("/rss"),
            StaticRoute::new(template, false),
        );

        let obj = TemplateValue::Object(hash_map! {
          "url".to_string() => TemplateValue::Text("/rss".to_string()),
          "name".to_string() => TemplateValue::Text("rss".to_string()),
        });

        Self::add_to_static_pages(&mut state.context, obj);

        self
    }
}
