use std::fmt::{self, Display, Formatter};

#[derive(Debug)]
pub enum JsonError {
    MissingField,
    UnexpectedEOF,
    InvalidNumber,
    UnexpectedToken(char, char, usize),
}

impl Display for JsonError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
        //todo propper
    }
}
