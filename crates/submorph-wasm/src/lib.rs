//! WebAssembly bindings for submorph, used by the web UI (`web/src/wasm/`).
//!
//! The JSON contract lives in [`submorph::api`] (shared with `submorph serve`);
//! the `#[wasm_bindgen]` wrappers here only pass strings and add a clock.

pub use submorph::api::*;

#[cfg(target_arch = "wasm32")]
mod bindings {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        // `performance` exists in windows and workers alike.
        #[wasm_bindgen(js_namespace = performance, js_name = now)]
        fn performance_now() -> f64;
    }

    #[wasm_bindgen]
    pub fn convert(input: &str, target: &str, options_json: &str) -> String {
        submorph::api::convert_json(input, target, options_json, &|| performance_now())
    }

    #[wasm_bindgen]
    pub fn matrix(input: &str, options_json: &str) -> String {
        submorph::api::matrix_json(input, options_json)
    }

    #[wasm_bindgen]
    pub fn targets() -> String {
        submorph::api::targets_json()
    }

    #[wasm_bindgen]
    pub fn options() -> String {
        submorph::api::options_json()
    }

    #[wasm_bindgen]
    pub fn version() -> String {
        submorph::api::VERSION.to_string()
    }
}
