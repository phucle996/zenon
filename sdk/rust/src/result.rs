use zenon_core::{Result, ZenonError};
use zenon_transport::{WireColDesc, WireValue, decode_columnar_chunk, decode_row_chunk};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawChunk {
    pub bytes: Vec<u8>,
    pub is_columnar: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct QueryResult {
    pub columns: Vec<WireColDesc>,
    pub rows: Vec<Vec<WireValue>>,
    pub rows_affected: u64,
    pub tag: String,
    pub raw_chunks: Vec<RawChunk>,
}

pub fn decode_raw_chunk(
    chunk: &RawChunk,
    schema_hint: Option<&[WireColDesc]>,
) -> Result<(Vec<WireColDesc>, Vec<Vec<WireValue>>)> {
    if chunk.is_columnar {
        decode_columnar_chunk(&chunk.bytes, schema_hint)
    } else {
        decode_row_chunk(&chunk.bytes, schema_hint)
    }
}

pub fn decode_raw_chunks(chunks: &[RawChunk]) -> Result<(Vec<WireColDesc>, Vec<Vec<WireValue>>)> {
    let mut columns = Vec::new();
    let mut rows = Vec::new();
    for chunk in chunks {
        let hint = if columns.is_empty() {
            None
        } else {
            Some(columns.as_slice())
        };
        let (cols, mut chunk_rows) = decode_raw_chunk(chunk, hint)?;
        if columns.is_empty() && !cols.is_empty() {
            columns = cols;
        }
        rows.append(&mut chunk_rows);
    }
    Ok((columns, rows))
}

impl QueryResult {
    fn cell(&self, row: usize, col: usize) -> Result<&WireValue> {
        let r = self
            .rows
            .get(row)
            .ok_or_else(|| ZenonError::InvalidArg(format!("row index {row} out of bounds")))?;
        r.get(col)
            .ok_or_else(|| ZenonError::InvalidArg(format!("column index {col} out of bounds")))
    }

    pub fn is_null(&self, row: usize, col: usize) -> Result<bool> {
        Ok(matches!(self.cell(row, col)?, WireValue::Null))
    }

    pub fn get_i64(&self, row: usize, col: usize) -> Result<Option<i64>> {
        match self.cell(row, col)? {
            WireValue::Null => Ok(None),
            WireValue::Int64(v) | WireValue::Timestamp(v) => Ok(Some(*v)),
            other => Err(ZenonError::InvalidArg(format!(
                "column {col} is not i64/timestamp: {other:?}"
            ))),
        }
    }

    pub fn get_f64(&self, row: usize, col: usize) -> Result<Option<f64>> {
        match self.cell(row, col)? {
            WireValue::Null => Ok(None),
            WireValue::Float64(v) => Ok(Some(*v)),
            other => Err(ZenonError::InvalidArg(format!(
                "column {col} is not f64: {other:?}"
            ))),
        }
    }

    pub fn get_bool(&self, row: usize, col: usize) -> Result<Option<bool>> {
        match self.cell(row, col)? {
            WireValue::Null => Ok(None),
            WireValue::Bool(v) => Ok(Some(*v)),
            other => Err(ZenonError::InvalidArg(format!(
                "column {col} is not bool: {other:?}"
            ))),
        }
    }

    pub fn get_str(&self, row: usize, col: usize) -> Result<Option<&str>> {
        match self.cell(row, col)? {
            WireValue::Null => Ok(None),
            WireValue::Text(s) => Ok(Some(s.as_str())),
            other => Err(ZenonError::InvalidArg(format!(
                "column {col} is not text: {other:?}"
            ))),
        }
    }

    pub fn get_bytes(&self, row: usize, col: usize) -> Result<Option<&[u8]>> {
        match self.cell(row, col)? {
            WireValue::Null => Ok(None),
            WireValue::Bytes(b) => Ok(Some(b.as_slice())),
            WireValue::Text(s) => Ok(Some(s.as_bytes())),
            other => Err(ZenonError::InvalidArg(format!(
                "column {col} is not bytes/text: {other:?}"
            ))),
        }
    }
}
