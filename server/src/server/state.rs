use crate::runtime::{
    assets::content::Content, config::config::Config, construct_context, db::db::Db,
    templating::context::Context,
};

#[derive(Debug)]
pub struct State<'a> {
    pub content: Content,
    pub context: Context,
    pub db: &'a mut Db,
}

impl<'a> State<'a> {
    pub fn new(config: &Config, db: &'a mut Db) -> Self {
        let content = Content::load_embedded();

        Self {
            context: construct_context(&content, config),
            content,
            db,
        }
    }
}
