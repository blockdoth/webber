use crate::runtime::json::{error::JsonError, traits::Serialize};

pub struct StructWriter<'a> {
    writer: &'a mut JsonWriter,
    first: bool,
}

impl StructWriter<'_> {
    pub fn field(&mut self, name: &str, value: &impl Serialize) -> Result<(), JsonError> {
        if !self.first {
            self.writer.buffer.push(b',');
        }

        self.first = false;

        name.serialize(self.writer)?;
        self.writer.buffer.push(b':');
        value.serialize(self.writer)
    }
}

pub struct JsonWriter {
    pub buffer: Vec<u8>,
}

impl JsonWriter {
    pub fn new() -> Self {
        JsonWriter { buffer: Vec::new() }
    }

    pub fn finish(self) -> Vec<u8> {
        self.buffer
    }

    pub fn finish_string(&self) -> &str {
        unsafe { str::from_utf8_unchecked(&self.buffer) }
    }

    pub fn con_struct(
        &mut self,
        f: impl FnOnce(&mut StructWriter) -> Result<(), JsonError>,
    ) -> Result<(), JsonError> {
        self.buffer.push(b'{');

        let mut state = StructWriter {
            writer: self,
            first: true,
        };

        f(&mut state)?;

        state.writer.buffer.push(b'}');

        Ok(())
    }
}

impl Default for JsonWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl Serialize for &str {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        out.buffer.push(b'"');

        for byte in self.bytes() {
            match byte {
                b'"' => out.buffer.extend_from_slice(b"\\\""),
                b'\\' => out.buffer.extend_from_slice(b"\\\\"),
                b'\n' => out.buffer.extend_from_slice(b"\\n"),
                b'\r' => out.buffer.extend_from_slice(b"\\r"),
                b'\t' => out.buffer.extend_from_slice(b"\\t"),
                _ => out.buffer.push(byte),
            }
        }

        out.buffer.push(b'"');

        Ok(())
    }
}

impl Serialize for String {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        self.as_str().serialize(out)?;
        Ok(())
    }
}

impl Serialize for i64 {
    fn serialize(&self, out: &mut JsonWriter) -> Result<(), JsonError> {
        let mut buffer = [0u8; 20];

        let mut value = self.unsigned_abs();
        let mut index = buffer.len();

        loop {
            index -= 1;
            buffer[index] = b'0' + (value % 10) as u8;
            value /= 10;

            if value == 0 {
                break;
            }
        }

        if *self < 0 {
            index -= 1;
            buffer[index] = b'-';
        }

        out.buffer.extend_from_slice(&buffer[index..]);

        Ok(())
    }
}
