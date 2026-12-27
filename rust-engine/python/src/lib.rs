//! `sudarshan_native`: the Rust kernels the Python services call in-process.
//! Loaded by `sudarshan_core.native`. APK parsing stays in the separate
//! `sudarshan-static` process, because that input is hostile.
use pyo3::{prelude::*, types::PyString};
use sudarshan_vide::{color, difflib, js};

/// Text taken from a sample. Python strings can hold lone surrogates, which
/// Rust strings cannot; replace them instead of raising, or an app could
/// switch a check off by displaying one.
struct Text(String);

impl<'py> FromPyObject<'_, 'py> for Text {
    type Error = PyErr;

    fn extract(value: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        Ok(Text(
            value.cast::<PyString>()?.to_string_lossy().into_owned(),
        ))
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
    fn sequence_ratio(a: Text, b: Text) -> f64 {
        difflib::ratio(&a.0, &b.0)
    }

    #[pyfunction]
    fn js_ui_strings(bundle: &Bound<'_, PyString>) -> Vec<String> {
        let bundle = bundle.to_string_lossy();
        js::ui_strings(&bundle)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    #[pyfunction]
    fn js_tags(bundle: &Bound<'_, PyString>) -> Vec<String> {
        let bundle = bundle.to_string_lossy();
        js::tags(&bundle).into_iter().map(Into::into).collect()
    }
}
