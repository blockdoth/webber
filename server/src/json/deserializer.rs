use crate::runtime::json::traits::Deserialize;
use crate::runtime::json::{error::JsonError, traits::DeserializeFrom};

pub struct JsonParser<'a> {
    pub input: &'a str,
    pub cursor: usize,
}

impl<'a> JsonParser<'a> {
    pub fn new(input: &'a str) -> Self {
        Self { input, cursor: 0 }
    }

    pub fn object(
        &mut self,
        f: impl FnOnce(&mut ObjectParser<'_, 'a>) -> Result<(), JsonError>,
    ) -> Result<(), JsonError> {
        self.consume('{')?;

        let mut object_parser = ObjectParser::new(self);
        f(&mut object_parser)?;
        self.consume('}')?;
        Ok(())
    }

    pub fn peek(&self) -> Result<char, JsonError> {
        self.input
            .get(self.cursor..)
            .and_then(|s| s.chars().next())
            .ok_or(JsonError::UnexpectedEOF)
    }

    pub fn until(&mut self, chr: char) -> Result<usize, JsonError> {
        if let Some(len) = self.input[self.cursor..].find(chr) {
            self.cursor += len;
            Ok(self.cursor)
        } else {
            Err(JsonError::UnexpectedEOF)
        }
    }

    fn consume(&mut self, chr: char) -> Result<(), JsonError> {
        match self.peek()? {
            found if found == chr => {
                self.cursor += chr.len_utf8();
                Ok(())
            }
            unexpected => Err(JsonError::UnexpectedToken(unexpected, chr, self.cursor)),
        }
    }

    fn try_consume(&mut self, chr: char) -> bool {
        match self.peek() {
            Ok(found) if found == chr => {
                self.cursor += chr.len_utf8();
                true
            }
            _ => false,
        }
    }

    pub fn skip_whitespace(&mut self) -> Result<(), JsonError> {
        while self.try_consume(' ') {}
        Ok(())
    }

    pub fn deserialize_str(&mut self) -> Result<&'a str, JsonError> {
        self.consume('"')?;

        let start = self.cursor;
        let end = self.until('"')?;
        self.consume('"')?;
        Ok(&self.input[start..end])
    }
}

pub struct ObjectParser<'a, 'b> {
    parser: &'a mut JsonParser<'b>,
    first: bool,
}

impl<'a, 'b> ObjectParser<'a, 'b> {
    pub fn new(parser: &'a mut JsonParser<'b>) -> Self {
        Self {
            parser,
            first: true,
        }
    }

    pub fn next_field(&mut self) -> Result<Option<&'b str>, JsonError> {
        self.parser.skip_whitespace()?;

        if self.parser.peek()? == '}' {
            return Ok(None);
        }
        if !self.first {
            self.parser.consume(',')?;
            self.parser.skip_whitespace()?;
        }

        self.first = false;

        let key = self.parser.deserialize_str()?;

        self.parser.skip_whitespace()?;
        self.parser.consume(':')?;
        self.parser.skip_whitespace()?;

        Ok(Some(key))
    }

    pub fn value<T>(&mut self) -> Result<T, JsonError>
    where
        T: DeserializeFrom<'b>,
    {
        T::deserialize_from(self.parser)
    }

    pub fn skip_value(&mut self) -> Result<(), JsonError> {
        if self.parser.peek()? == '{' {
            self.parser.consume('{')?;

            let mut depth = 1;
            loop {
                match self.parser.peek()? {
                    '{' => {
                        self.parser.cursor += 1;
                        depth += 1
                    }
                    '}' => {
                        self.parser.cursor += 1;
                        depth += 1
                    }
                    chr => self.parser.cursor += chr.len_utf8(),
                }

                if depth == 0 {
                    break;
                }
            }
            Ok(())
        } else {
            self.parser.until(',')?;
            Ok(())
        }
    }
}

impl Deserialize for &str {
    fn deserialize<'a, T>(&'a self) -> Result<T, JsonError>
    where
        T: DeserializeFrom<'a>,
    {
        let mut parser = JsonParser::new(self);
        let value = T::deserialize_from(&mut parser)?;
        Ok(value)
    }
}

impl<'a> DeserializeFrom<'a> for &'a str {
    fn deserialize_from(parser: &mut JsonParser<'a>) -> Result<Self, JsonError> {
        parser.deserialize_str()
    }
}
impl DeserializeFrom<'_> for String {
    fn deserialize_from(parser: &mut JsonParser<'_>) -> Result<Self, JsonError> {
        Ok(parser.deserialize_str()?.to_string())
    }
}

impl DeserializeFrom<'_> for i64 {
    fn deserialize_from(parser: &mut JsonParser) -> Result<Self, JsonError> {
        parser.skip_whitespace()?;

        let start = parser.cursor;

        if parser.peek()? == '-' {
            parser.cursor += 1;
        }

        while matches!(parser.peek(), Ok('0'..='9')) {
            parser.cursor += 1;
        }

        if parser.cursor == start
            || (parser.cursor == start + 1 && parser.input.as_bytes()[start] == b'-')
        {
            return Err(JsonError::InvalidNumber);
        }

        let value = parser.input[start..parser.cursor]
            .parse::<i64>()
            .map_err(|_| JsonError::InvalidNumber)?;

        Ok(value)
    }
}
