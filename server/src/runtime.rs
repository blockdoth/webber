pub mod assets;
pub mod config;
pub mod db;
pub mod jpeg;
pub mod json;
pub mod markdown;
pub mod metrics;
pub mod misc;
pub mod server;
pub mod templating;

#[cfg(generated)]
use crate::runtime::misc::date::Date;
use std::net::TcpListener;

use crate::runtime::{
    assets::content::Content,
    config::{config::Config, parser::TomlishValue},
    db::db::Db,
    metrics::metrics::Metrics,
    misc::{
        cli::{self},
        sighandlers::{self},
    },
    server::{
        error::ServerError, router::Router, server::HttpServer, services::timer_queue::Scheduler,
    },
    templating::context::Context,
};

#[cfg(generated)]
use crate::comptime::GIT_HASH_LONG;
#[cfg(generated)]
use crate::comptime::GIT_HASH_SHORT;
#[cfg(generated)]
use crate::comptime::last_build_date;

pub fn runtime() -> Result<(), ServerError> {
    let args = std::env::args();
    if cli::run_arg_tools(args)? {
        return Ok(());
    }

    #[cfg(generated)]
    let mut config = Config::load_embeded_config();
    #[cfg(not(generated))]
    let mut config = Config::default();

    // println!("Config:\n{config:#?}");

    sighandlers::register_signal_handlers();
    let mut db = Db::init()?;
    loop {
        match start_server(config.populate_env(), &mut db) {
            Err(ServerError::ReloadConfig(new_config)) => {
                println!("Restarting server");
                db.sync()?;
                config = *new_config
            }
            e => return e,
        }
    }
}

pub fn start_server(config: Config, db: &mut Db) -> Result<(), ServerError> {
    // db.test_counter()?;
    // db.sync()?;

    let content = Content::load_embedded();
    // println!("{:?}", content.assets.collect_kv_mut().iter().map(|(a,_)| a.to_string_lossy()).collect::<String>());

    let context = construct_context(&content, &config);
    let socket_addr = format!("{}:{}", config.host, config.port);

    let scheduler = Scheduler::from_config(&config);
    let router = Router::from_config(config, content, context, db);

    let listener: TcpListener = TcpListener::bind(&socket_addr).expect("Unable to bind to socket");
    println!("Started listening on socket http://{socket_addr}");

    let metrics = Metrics::new();

    HttpServer::new().serve(listener, router, scheduler, metrics)
}

fn construct_context(content: &Content, config: &Config) -> Context {
    let mut context = Context::new();

    for (var_name, tomlish_value) in &config.variables {
        let templates_value = tomlish_value.clone().resolve(content, &config.assets_path);
        match tomlish_value {
            TomlishValue::Path(path, _) | TomlishValue::ContentPath(path, _) => {
                context
                    .generated_to_asset_map
                    .insert(path.clone(), var_name.clone());
            }
            _ => {}
        }

        context.insert_global(var_name, templates_value); // TODO remove clone
    }
    #[cfg(generated)]
    {
        context.insert_global(
            "last_build_date",
            Date::from_systemtime(last_build_date()).expect("invariant"),
        );
        context.insert_global("now", Date::days().expect("invariant"));
        context.insert_global("git_hash_short", GIT_HASH_SHORT.to_string());
        context.insert_global("git_hash_long", GIT_HASH_LONG.to_string());
    }

    context.insert_global("hotreload", cfg!(debug_assertions));

    context
}
