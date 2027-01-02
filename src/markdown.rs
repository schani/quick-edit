//! Markdown syntax highlighting, using Zed's tree-sitter grammar and queries.

use std::borrow::Cow;
use std::sync::Arc;

use anyhow::Result;
use futures::FutureExt as _;
use gpui::App;
use language::{Language, LanguageRegistry, LoadedLanguage};
use theme::Theme;

pub struct Markdown {
    pub language: Arc<Language>,
    /// Resolves the inline-Markdown injection inside each block.
    pub registry: Arc<LanguageRegistry>,
}

impl Markdown {
    pub fn load(cx: &App) -> Result<Self> {
        let registry = Arc::new(LanguageRegistry::new(cx.background_executor().clone()));
        registry.register_native_grammars([
            ("markdown", tree_sitter_md::LANGUAGE),
            ("markdown-inline", tree_sitter_md::INLINE_LANGUAGE),
        ]);
        let inline = grammars::load_config("markdown-inline");
        registry.register_language(
            inline.name.clone(),
            inline.grammar.clone(),
            inline.matcher.clone(),
            inline.hidden,
            None,
            Arc::new(move || {
                let config = inline.clone();
                async move {
                    Ok(LoadedLanguage {
                        config,
                        queries: grammars::load_queries("markdown-inline"),
                        context_provider: None,
                        toolchain_provider: None,
                        manifest_name: None,
                    })
                }
                .boxed()
            }),
        );
        let mut queries = grammars::load_queries("markdown");
        if let Some(brackets) = queries.brackets.take() {
            queries.brackets = Some(Cow::Owned(without_single_quote_brackets(&brackets)));
        }
        let language = Language::new(
            grammars::load_config("markdown"),
            Some(tree_sitter_md::LANGUAGE.into()),
        )
        .with_queries(queries)?;
        Ok(Self {
            language: Arc::new(language),
            registry,
        })
    }

    /// Highlight colors are resolved against a theme; redo this when it changes.
    pub fn set_theme(&self, theme: Arc<Theme>) {
        self.language.set_theme(theme.syntax());
        self.registry.set_theme(theme);
    }
}

/// Drops the `'` pair from Zed's Markdown `brackets.scm` so apostrophes in prose
/// (like `can't` or `Datadog's`) aren't highlighted as matching brackets.
fn without_single_quote_brackets(query: &str) -> String {
    query
        .split("\n\n")
        .filter(|stanza| !stanza.contains(r#""'""#))
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_single_quote_bracket_pair() {
        let mut queries = grammars::load_queries("markdown");
        let original = queries.brackets.take().expect("markdown has brackets.scm");
        assert!(original.contains(r#""'""#));

        let filtered = without_single_quote_brackets(&original);
        assert!(!filtered.contains(r#""'""#));
        assert!(filtered.contains(r#""(" @open"#));

        queries.brackets = Some(Cow::Owned(filtered));
        Language::new(
            grammars::load_config("markdown"),
            Some(tree_sitter_md::LANGUAGE.into()),
        )
        .with_queries(queries)
        .expect("filtered markdown queries compile");
    }
}
