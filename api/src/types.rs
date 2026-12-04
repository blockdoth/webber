use crate::runtime::json::traits::Deserialize;
use crate::runtime::json::{
    deserializer::JsonParser,
    error::JsonError,
    serializer::JsonWriter,
    traits::{DeserializeFrom, Serialize},
};

#[derive(Debug)]
pub struct TestJson<'a> {
    pub string: String,
    pub number: i64,
    pub object: TestJsonObject<'a>,
}

#[derive(Debug)]
pub struct TestJsonObject<'a> {
    pub borrowed_string: &'a str,
}

impl Serialize for TestJson<'_> {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|s| {
            s.field("string", &self.string)?;
            s.field("number", &self.number)?;
            s.field("object", &self.object)?;
            Ok(())
        })
    }
}

impl Serialize for TestJsonObject<'_> {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.con_struct(|s| s.field("string", &self.borrowed_string))
    }
}

impl<'a> DeserializeFrom<'a> for TestJsonObject<'a> {
    fn deserialize_from(parser: &mut JsonParser<'a>) -> Result<Self, JsonError> {
        let mut string = None;
        parser.object(|obj| {
            while let Some(key) = obj.next_field()? {
                match key {
                    "string" => string = Some(obj.value()?),
                    _ => obj.skip_value()?,
                }
            }

            Ok(())
        })?;

        Ok(Self {
            borrowed_string: string.ok_or(JsonError::MissingField)?,
        })
    }
}

impl<'a> DeserializeFrom<'a> for TestJson<'a> {
    fn deserialize_from(parser: &mut JsonParser<'a>) -> Result<Self, JsonError> {
        let mut string = None;
        let mut number = None;
        let mut object = None;

        parser.object(|obj| {
            while let Some(key) = obj.next_field()? {
                match key {
                    "string" => string = Some(obj.value()?),
                    "number" => number = Some(obj.value()?),
                    "object" => object = Some(obj.value()?),
                    _ => obj.skip_value()?,
                }
            }

            Ok(())
        })?;

        Ok(Self {
            string: string.ok_or(JsonError::MissingField)?,
            number: number.ok_or(JsonError::MissingField)?,
            object: object.ok_or(JsonError::MissingField)?,
        })
    }
}
