use std::borrow::Cow;
use std::collections::HashMap;
use std::hash_map;

use crate::runtime::assets::asset::AssetData;
use crate::runtime::db::db::Db;
use crate::runtime::json::serializer::JsonWriter;
use crate::runtime::json::traits::Serialize;
use crate::runtime::metrics::metrics::Metrics;
use crate::runtime::server::error::HttpServerError;
use crate::runtime::server::server::HttpRequestHeader;
use crate::runtime::server::services::api::Api;
use crate::runtime::server::services::api::ApiContext;
use crate::runtime::server::services::api::ApiHandlerFn;

#[cfg(debug_assertions)]
use crate::types::{TestJson, TestJsonObject};

#[cfg(not(debug_assertions))]
use crate::runtime::server::services::api::types::{TestJson, TestJsonObject};

#[unsafe(no_mangle)]
pub fn register_handlers() -> HashMap<String, ApiHandlerFn> {
    hash_map! {
        "/api/balls".to_owned() => imported_handler_1 as ApiHandlerFn,
        "/api/rocks".to_owned() => imported_handler_2 as ApiHandlerFn,
        "/api/json".to_owned() => imported_handler_3 as ApiHandlerFn,
        "/api/metrics".to_owned() => imported_handler_4 as ApiHandlerFn,
    }
}

pub fn imported_handler_1(
    header: &HttpRequestHeader,
    body: AssetData,
    _ctx: ApiContext,
) -> Result<AssetData, HttpServerError> {
    println!("handler 1");

    Ok(AssetData::Empty)
}

pub fn imported_handler_2(
    header: &HttpRequestHeader,
    body: AssetData,
    _ctx: ApiContext,
) -> Result<AssetData, HttpServerError> {
    println!("handler 2");

    Ok(AssetData::Empty)
}

pub fn imported_handler_3(
    header: &HttpRequestHeader,
    body: AssetData,
    _ctx: ApiContext,
) -> Result<AssetData, HttpServerError> {
    let json = TestJson {
        string: "string".to_string(),
        number: 213123,
        object: TestJsonObject {
            borrowed_string: "borrowed",
        },
    };

    let mut writer = JsonWriter::new();
    json.serialize(&mut writer).unwrap();

    let json = writer.finish_string();

    Ok(AssetData::Json(Cow::Owned(json.to_string())))
}

pub fn imported_handler_4(
    header: &HttpRequestHeader,
    body: AssetData,
    ctx: ApiContext,
) -> Result<AssetData, HttpServerError> {
    let want_json = header.query.is_some_and(|q| q == "format=json");

    let metrics_string = if want_json {
        ctx.metrics.to_json_string(ctx.db.get_metrics())
    } else {
        ctx.metrics.to_openmetrics_string(ctx.db.get_metrics())
    };

    if want_json {
        Ok(AssetData::Json(Cow::Owned(metrics_string)))
    } else {
        Ok(AssetData::Text(Cow::Owned(metrics_string)))
    }
}
