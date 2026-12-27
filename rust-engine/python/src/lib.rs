//! `sudarshan_native`: the Rust kernels the Python services call in-process.
//! Loaded by `sudarshan_core.native`. APK parsing stays in the separate
//! `sudarshan-static` process, because that input is hostile.
use pyo3::{
    prelude::*,
    types::{PyBytes, PyString},
};
use std::path::PathBuf;
use sudarshan_vide::{color, dex, difflib, js, resources};

fn code_points(value: &Bound<'_, PyString>) -> PyResult<Vec<u32>> {
    if let Ok(text) = value.to_str() {
        return Ok(text.chars().map(u32::from).collect());
    }
    let bytes = value.call_method1("encode", ("utf-32-le", "surrogatepass"))?;
    let bytes = bytes.cast::<PyBytes>()?.as_bytes();
    Ok(bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect())
}

/// Text taken from a sample. Python strings can hold lone surrogates, which
/// Rust strings cannot; replace each instead of raising, or an app could
/// switch a check off by displaying one.
struct Text(String);

impl<'py> FromPyObject<'_, 'py> for Text {
    type Error = PyErr;

    fn extract(value: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        let value = value.cast::<PyString>()?;
        if let Ok(text) = value.to_str() {
            return Ok(Text(text.into()));
        }
        let replaced = code_points(&value)?
            .into_iter()
            .map(|c| char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        Ok(Text(replaced))
    }
}

impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[pymodule]
mod sudarshan_native {
    use super::*;

    #[pyfunction]
    fn color_distance(a: Text, b: Text) -> f64 {
        color::distance(&a.0, &b.0)
    }

    #[pyfunction]
    fn is_brand_color(value: Text) -> bool {
        color::is_brand(&value.0)
    }

    /// `[(palette index, ΔE) or None]`, one per colour.
    #[pyfunction]
    fn nearest_colors(colors: Vec<Text>, palette: Vec<Text>) -> Vec<Option<(usize, f64)>> {
        color::nearest(&colors, &palette)
    }

    /// `difflib.SequenceMatcher(None, a, b).ratio()`.
    #[pyfunction]
    fn sequence_ratio(a: &Bound<'_, PyString>, b: &Bound<'_, PyString>) -> PyResult<f64> {
        Ok(difflib::ratio(&code_points(a)?, &code_points(b)?))
    }

    /// Banking labels from the constant pool of these DEX files.
    #[pyfunction]
    fn dex_labels(py: Python<'_>, files: Vec<PathBuf>, limit: usize) -> Vec<String> {
        py.detach(|| dex::labels(&files, limit))
    }

    /// Colours written in the XML files under a `res` folder.
    #[pyfunction]
    fn resource_colors(py: Python<'_>, res: PathBuf) -> Vec<String> {
        py.detach(|| resources::colors(&res))
    }

    #[pyfunction]
    fn js_ui_strings(bundle: Text) -> Vec<String> {
        js::ui_strings(&bundle.0)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    #[pyfunction]
    fn js_tags(bundle: Text) -> Vec<String> {
        js::tags(&bundle.0).into_iter().map(Into::into).collect()
    }
}
