use std::str::{self};

use crate::runtime::json::traits::Deserialize;
use crate::runtime::json::{
    deserializer::JsonParser,
    error::JsonError,
    serializer::JsonWriter,
    traits::{DeserializeFrom, Serialize},
};

pub fn test_json() -> Result<(), JsonError> {
    let mut writer = JsonWriter::new();

    let t = TestJson {
        string: "string".to_string(),
        number: 23,
        object: TestJsonObject {
            borrowed_string: "strong",
        },
    };

    t.serialize(&mut writer)?;

    let json_str = writer.finish_string();
    println!("{json_str}");

    let json_struct: TestJson = json_str.deserialize()?;

    println!("{json_struct:?}");
    Ok(())
}
