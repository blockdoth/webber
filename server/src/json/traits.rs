use crate::runtime::json::{deserializer::JsonParser, error::JsonError, serializer::JsonWriter};

pub trait Serialize {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError>;
}

pub trait Deserialize {
    fn deserialize<'a, T>(&'a self) -> Result<T, JsonError>
    where
        T: DeserializeFrom<'a>;
}

pub trait DeserializeFrom<'a>: Sized {
    fn deserialize_from(parser: &mut JsonParser<'a>) -> Result<Self, JsonError>;
}
