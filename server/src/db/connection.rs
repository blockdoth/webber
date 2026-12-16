use std::cell::{Ref, RefCell, RefMut};
use std::error::Error;
use std::ffi::{CStr, CString, c_int};
use std::fmt::Debug;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::slice;
use std::str::FromStr;
use std::{fs, vec};

use crate::runtime::db::bindings::{
    SQLITE_DESERIALIZE_FLAG_FREEONCLOSE, SQLITE_DESERIALIZE_FLAG_RESIZEABLE, SQLITE_DONE,
    SQLITE_OK, SQLITE_ROW, sqlite3_bind_blob, sqlite3_bind_int64, sqlite3_bind_text, sqlite3_close,
    sqlite3_column_blob, sqlite3_column_bytes, sqlite3_column_int64, sqlite3_column_text,
    sqlite3_deserialize, sqlite3_errmsg, sqlite3_finalize, sqlite3_handle, sqlite3_malloc64,
    sqlite3_open, sqlite3_prepare_v2, sqlite3_reset, sqlite3_serialize, sqlite3_step, sqlite3_stmt,
};
use crate::runtime::metrics::types::DatabaseMetrics;
use crate::runtime::misc::byte_stuff;

#[derive(Debug)]
pub struct Connection {
    handle: *mut sqlite3_handle,
    metrics: RefCell<DatabaseMetrics>,
}

impl Connection {
    pub fn open(path: &str, metrics: DatabaseMetrics) -> Result<Self, Box<dyn Error>> {
        let c_string = CString::from_str(path)?;
        let mut handle: *mut sqlite3_handle = null_mut();

        let status = unsafe { sqlite3_open(c_string.as_ptr(), &raw mut handle) };

        match status {
            SQLITE_OK => Ok(Self {
                handle,
                metrics: RefCell::new(metrics),
            }),
            code => Err(format!("Opening db at {path} failed with code {code}").into()),
        }
    }

    pub fn transaction<F>(&self, query_fn: F) -> Result<(), Box<dyn Error>>
    where
        F: FnOnce(&TransactionCtx) -> Result<(), Box<dyn Error>>,
    {
        let metrics = self.metrics.borrow();
        let opp = metrics.query_duration.start();

        let ctx = TransactionCtx { conn: self };
        ctx.execute("BEGIN TRANSACTION;")?;

        match query_fn(&ctx) {
            Ok(()) => {
                ctx.execute("COMMIT;")?;
                opp.success();
                Ok(())
            }
            Err(error) => {
                ctx.execute("ROLLBACK;")?;
                drop(opp);
                ctx.conn.metrics_mut().errors_total.inc();
                Err(error)
            }
        }
    }

    fn prepare(&self, sql: &str) -> Result<Statement, Box<dyn Error>> {
        let sql = CString::new(sql)?;
        let mut statement_handle: *mut sqlite3_stmt = null_mut();

        let status = unsafe {
            sqlite3_prepare_v2(
                self.handle,
                sql.as_ptr(),
                -1,
                &raw mut statement_handle,
                null_mut(),
            )
        };

        match status {
            SQLITE_OK => Ok(Statement {
                handle: statement_handle,
            }),
            code => Err(format!(
                "sqlite3_prepare_v2 failed with code {}",
                Self::to_sqlite_err(code, Some(self))
            )
            .into()),
        }
    }

    pub fn execute_raw(&self, sql: &str) -> Result<(), Box<dyn Error>> {
        let mut metrics = self.metrics.borrow_mut();
        metrics.queries_total.inc();
        let opp = metrics.query_duration.start();

        let ctx = TransactionCtx { conn: self };

        match ctx.execute(sql) {
            Ok(_) => {
                opp.success();
                Ok(())
            }
            Err(e) => {
                self.metrics.borrow_mut().errors_total.inc();
                Err(e)
            }
        }
    }

    pub fn insert_raw(&self, sql: &str, binds: &[Bind]) -> Result<(), Box<dyn Error>> {
        let mut metrics = self.metrics.borrow_mut();
        metrics.queries_total.inc();
        let opp = metrics.query_duration.start();

        let ctx = TransactionCtx { conn: self };

        match ctx.insert(sql, binds) {
            Ok(_) => {
                opp.success();
                Ok(())
            }
            Err(e) => {
                drop(opp);
                self.metrics.borrow_mut().errors_total.inc();
                Err(e)
            }
        }
    }

    pub fn querry_raw(
        &self,
        sql: &str,
        binds: &[Bind],
        return_typ: &[ColumnTyp],
    ) -> Result<SqlResult, Box<dyn Error>> {
        let mut metrics = self.metrics.borrow_mut();
        metrics.queries_total.inc();
        let opp = metrics.query_duration.start();

        let ctx = TransactionCtx { conn: self };
        match ctx.querry(sql, binds, return_typ) {
            Ok(res) => {
                opp.success();
                Ok(res)
            }
            Err(e) => {
                drop(opp);
                self.metrics.borrow_mut().errors_total.inc();
                Err(e)
            }
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let serialized_db_size = &mut 0;
        let flags = 0;

        unsafe {
            let serialized_db_ptr =
                sqlite3_serialize(self.handle, null(), serialized_db_size, flags);

            let bytes =
                slice::from_raw_parts(serialized_db_ptr.cast(), (*serialized_db_size) as usize)
                    .to_vec();

            sqlite3_close(serialized_db_ptr.cast_mut().cast());
            bytes
        }
    }

    pub fn deserialize(
        content: &[u8],
        metrics: DatabaseMetrics,
    ) -> Result<Connection, Box<dyn Error>> {
        let content_len = content.len() as u64;

        let buffer = unsafe { sqlite3_malloc64(content_len) }.cast::<u8>();

        unsafe {
            std::ptr::copy_nonoverlapping(content.as_ptr(), buffer, content.len());
        }

        let conn = Connection::open(":memory:", metrics)?; // Temp empty db in memory
        let flags = SQLITE_DESERIALIZE_FLAG_FREEONCLOSE | SQLITE_DESERIALIZE_FLAG_RESIZEABLE;

        let status = unsafe {
            sqlite3_deserialize(conn.handle, null(), buffer, content_len, content_len, flags)
        };

        match status {
            SQLITE_OK => Ok(conn),
            code => Err(format!(
                "Deserializing db failed with code {}",
                Self::to_sqlite_err(code, None)
            )
            .into()),
        }
    }

    pub fn export_db_serialized(&self, path: PathBuf) -> Result<(), Box<dyn Error>> {
        let bytes = self.serialize();

        fs::write(&path, &bytes)?;
        println!(
            "Exported db of size {} to {path:?}",
            byte_stuff::pretty_bytes(bytes.len())
        );
        Ok(())
    }

    pub fn import_db(path: PathBuf) -> Result<Connection, Box<dyn Error>> {
        let metrics = DatabaseMetrics::new();
        let bytes = fs::read(&path)?;
        let conn = Connection::deserialize(&bytes, metrics)?;
        println!(
            "Imported db of size {} from {path:?}",
            byte_stuff::pretty_bytes(bytes.len())
        );

        Ok(conn)
    }

    fn sqlite_error_msg(conn: &Connection) -> String {
        unsafe {
            CStr::from_ptr(sqlite3_errmsg(conn.handle))
                .to_string_lossy()
                .into_owned()
        }
    }

    fn to_sqlite_err(code: i32, conn: Option<&Connection>) -> String {
        match code & 0xff {
            0 => "SQLITE_OK: operation completed successfully",
            1 if conn.is_none() => "SQLITE_ERROR: generic SQL error: {}",
            1 if let Some(conn) = conn => {
                return format!(
                    "SQLITE_ERROR: generic SQL error: {}",
                    Self::sqlite_error_msg(conn)
                );
            }
            2 => "SQLITE_INTERNAL: internal SQLite error",
            5 => "SQLITE_BUSY: database is busy",
            9 => "SQLITE_INTERRUPT: operation was interrupted",
            10 => "SQLITE_IOERR: disk I/O error",
            11 => "SQLITE_CORRUPT: database is corrupted",
            12 => "SQLITE_NOTFOUND: unknown operation or object",
            14 => "SQLITE_CANTOPEN: unable to open database file",
            17 => "SQLITE_SCHEMA: database schema changed",
            18 => "SQLITE_TOOBIG: string or blob is too large",
            19 => "SQLITE_CONSTRAINT: constraint violation",
            20 => "SQLITE_MISMATCH: datatype mismatch",
            21 => "SQLITE_MISUSE: SQLite API used incorrectly",
            25 => "SQLITE_RANGE: bind parameter or column index out of range",
            26 => "SQLITE_NOTADB: file is not a valid SQLite database",
            27 => "SQLITE_NOTICE: SQLite notice",
            28 => "SQLITE_WARNING: SQLite warning",
            100 => "SQLITE_ROW: sqlite3_step produced another row",
            101 => "SQLITE_DONE: sqlite3_step finished",
            _ => return format!("unknown SQLite result code {code}"),
        }
        .to_owned()
    }

    pub fn metrics_mut(&self) -> RefMut<'_, DatabaseMetrics> {
        self.metrics.borrow_mut()
    }

    pub fn metrics(&self) -> Ref<'_, DatabaseMetrics> {
        self.metrics.borrow()
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                sqlite3_close(self.handle);
            }

            self.handle = null_mut();
        }
    }
}

pub struct TransactionCtx<'a> {
    conn: &'a Connection,
}

impl TransactionCtx<'_> {
    pub fn execute(&self, sql: &str) -> Result<(), Box<dyn Error>> {
        let mut statement = self.conn.prepare(sql)?;

        if statement.step()? {
            Err("execute unexpectedly returned a row".into())
        } else {
            Ok(())
        }
    }

    pub fn insert_rows(
        &self,
        sql: &str,
        multi_binds: Vec<Vec<Bind>>,
    ) -> Result<(), Box<dyn Error>> {
        let mut statement = self.conn.prepare(sql)?;

        for binds in multi_binds {
            statement.bind_all(&binds)?;

            if statement.step()? {
                return Err(format!("insertion unexpectedly returned a row {sql}").into());
            }

            statement.reset_binds()?;
        }
        Ok(())
    }

    pub fn insert_rows_returning(
        &self,
        sql: &str,
        multi_binds: Vec<Vec<Bind>>,
        return_typ: &[ColumnTyp],
    ) -> Result<SqlResult, Box<dyn Error>> {
        let mut statement = self.conn.prepare(sql)?;
        let mut res = vec![vec![]; return_typ.len()];

        for binds in multi_binds {
            statement.bind_all(&binds)?;

            while statement.step()? {
                for (i, typ) in return_typ.iter().enumerate() {
                    let value = typ.get_from_statement(&statement, i)?;

                    res.get_mut(i).expect("invariant").push(value);
                }
            }

            statement.reset_binds()?;
        }
        Ok(SqlResult { inner: res })
    }

    pub fn insert(&self, sql: &str, binds: &[Bind]) -> Result<(), Box<dyn Error>> {
        let mut statement = self.conn.prepare(sql)?;
        statement.bind_all(binds)?;

        if statement.step()? {
            Err(format!("insertion unexpectedly returned a row {sql}").into())
        } else {
            Ok(())
        }
    }

    pub fn querry(
        &self,
        sql: &str,
        binds: &[Bind],
        return_typ: &[ColumnTyp],
    ) -> Result<SqlResult, Box<dyn Error>> {
        let mut statement = self.conn.prepare(sql)?;

        statement.bind_all(binds)?;

        let mut res = vec![vec![]; return_typ.len()];

        while statement.step()? {
            for (i, typ) in return_typ.iter().enumerate() {
                let value = typ.get_from_statement(&statement, i)?;

                res.get_mut(i).expect("invariant").push(value);
            }
        }

        Ok(SqlResult { inner: res })
    }
}

pub struct Statement {
    pub(crate) handle: *mut sqlite3_stmt,
}

impl Statement {
    fn step(&mut self) -> Result<bool, Box<dyn Error>> {
        let status = unsafe { sqlite3_step(self.handle) };

        match status {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            code => Err(format!(
                "sqlite3_step failed with code {}",
                Connection::to_sqlite_err(code, None)
            )
            .into()),
        }
    }
    fn bind_all(&self, binds: &[Bind]) -> Result<(), Box<dyn Error>> {
        for (i, bind) in binds.iter().enumerate() {
            bind.apply(self, i)?;
        }
        Ok(())
    }

    fn reset_binds(&self) -> Result<(), Box<dyn Error>> {
        let status = unsafe { sqlite3_reset(self.handle) };

        match status {
            SQLITE_OK => Ok(()),
            code => Err(format!(
                "sqlite3_step failed with code {}",
                Connection::to_sqlite_err(code, None)
            )
            .into()),
        }
    }
}

impl Drop for Statement {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                sqlite3_finalize(self.handle);
            }
        }
    }
}

#[derive(Debug)]
pub enum Bind<'a> {
    Text(&'a str),
    Int(i64),
    Blob(&'a [u8]),
}

impl Bind<'_> {
    fn apply(&self, statement: &Statement, index: usize) -> Result<(), Box<dyn Error>> {
        let statement = statement.handle;
        let index = index as c_int + 1; // Stinky sqlite is 1 indexed
        let status = match self {
            Bind::Text(value) => unsafe {
                sqlite3_bind_text(
                    statement,
                    index,
                    value.as_ptr().cast(),
                    value.len().try_into()?,
                    None,
                )
            },

            Bind::Int(value) => unsafe { sqlite3_bind_int64(statement, index, *value) },
            Bind::Blob(value) => unsafe {
                sqlite3_bind_blob(
                    statement,
                    index,
                    value.as_ptr().cast(),
                    value.len().try_into()?,
                    None,
                )
            },
        };

        match status {
            SQLITE_OK => Ok(()),
            code => Err(format!(
                "binding parameter {index} failed with code {} for {self:?}",
                Connection::to_sqlite_err(code, None)
            )
            .into()),
        }
    }
}

#[derive(Debug)]
pub struct SqlResult {
    inner: Vec<Vec<ColumnValue>>,
}

impl SqlResult {
    pub fn get_text_column(&self, idx: usize) -> Result<Vec<String>, Box<dyn Error>> {
        self.inner[idx]
            .iter()
            .map(|v| match v {
                ColumnValue::Text(s) => Ok(s.into()),
                ColumnValue::Null => Err("Null".into()),
                _ => Err("wrong type".into()),
            })
            .collect()
    }

    pub fn get_int_column(&self, idx: usize) -> Result<Vec<i64>, Box<dyn Error>> {
        self.inner[idx]
            .iter()
            .map(|v| match v {
                ColumnValue::Int(i) => Ok(*i),
                ColumnValue::Null => Err("Null".into()),
                _ => Err("wrong type".into()),
            })
            .collect()
    }

    pub fn get_blob_column(&self, idx: usize) -> Result<Vec<&[u8]>, Box<dyn Error>> {
        self.inner[idx]
            .iter()
            .map(|v| match v {
                ColumnValue::Blob(b) => Ok(b.as_slice()),
                ColumnValue::Null => Err("Null".into()),
                _ => Err("wrong type".into()),
            })
            .collect()
    }
}

pub enum ColumnTyp {
    Text,
    Int,
    Blob,
}

#[derive(Debug, Clone)]
pub enum ColumnValue {
    Text(String),
    Int(i64),
    Blob(Vec<u8>),
    Null,
}

impl ColumnTyp {
    fn get_from_statement(
        &self,
        statement: &Statement,
        column_index: usize,
    ) -> Result<ColumnValue, Box<dyn Error>> {
        let statement = statement.handle;
        let column_index = column_index.try_into()?;
        match self {
            ColumnTyp::Text => {
                let ptr = unsafe { sqlite3_column_text(statement, column_index) };

                if ptr.is_null() {
                    return Ok(ColumnValue::Null);
                }

                let len: usize =
                    unsafe { sqlite3_column_bytes(statement, column_index) }.try_into()?;

                let bytes = unsafe { slice::from_raw_parts(ptr, len) };

                Ok(ColumnValue::Text(str::from_utf8(bytes)?.to_owned()))
            }

            ColumnTyp::Int => Ok(ColumnValue::Int(unsafe {
                sqlite3_column_int64(statement, column_index)
            })),

            ColumnTyp::Blob => {
                let ptr = unsafe { sqlite3_column_blob(statement, column_index) };

                let len: usize =
                    unsafe { sqlite3_column_bytes(statement, column_index) }.try_into()?;

                if len == 0 {
                    return Ok(ColumnValue::Blob(Vec::new()));
                }

                if ptr.is_null() {
                    return Err("null blob pointer".into());
                }

                let bytes = unsafe { slice::from_raw_parts(ptr.cast(), len) };

                Ok(ColumnValue::Blob(bytes.to_vec()))
            }
        }
    }
}
