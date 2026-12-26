//! WebAssembly engine for the QuickEdit iPad/iOS PWA.

pub mod engine;
#[cfg(target_arch = "wasm32")]
pub mod fetch;
pub mod storage;
#[cfg(target_arch = "wasm32")]
pub mod wasm_api;

#[cfg(test)]
mod tests;
