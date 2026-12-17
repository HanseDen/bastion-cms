//! What an extension sees of a save: the inputs it declares in its signed manifest
//! (ADR 0014, Nr. 1).
//!
//! # Security
//!
//! The list is closed (I5): only the fields of the page being saved, as entered (checked and
//! normalised by the firewall) and as stored. An undeclared field never reaches the
//! extension. Every declared input needs the capability `content.read` for the content type
//! of the page; stored fields need the user's right to read drafts at the time of the save.
//! There is no input that depends on the page tree (in Phase 0).

use std::collections::BTreeSet;

/// One input an extension may declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum InputField {
    /// Title as entered.
    NewTitle,
    /// Slug as entered.
    NewSlug,
    /// Teaser as entered.
    NewTeaser,
    /// Link as entered (external URL or `page:<id>`).
    NewLink,
    /// Title as stored.
    StoredTitle,
    /// Slug as stored.
    StoredSlug,
    /// Teaser as stored.
    StoredTeaser,
    /// Link as stored.
    StoredLink,
}

impl InputField {
    /// Every input, in canonical order.
    pub const ALL: [Self; 8] = [
        Self::NewTitle,
        Self::NewSlug,
        Self::NewTeaser,
        Self::NewLink,
        Self::StoredTitle,
        Self::StoredSlug,
        Self::StoredTeaser,
        Self::StoredLink,
    ];

    /// The name in manifests, e.g. `new.title`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NewTitle => "new.title",
            Self::NewSlug => "new.slug",
            Self::NewTeaser => "new.teaser",
            Self::NewLink => "new.link",
            Self::StoredTitle => "stored.title",
            Self::StoredSlug => "stored.slug",
            Self::StoredTeaser => "stored.teaser",
            Self::StoredLink => "stored.link",
        }
    }

    /// The input with this exact name; unknown names are `None`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|input| input.as_str() == name)
    }

    /// Whether the input depends on the page tree (e.g. the parent page). None does in
    /// Phase 0. An extension with such an input is refused until step 3 of the save compares
    /// the tree version (ADR 0014, Nr. 1).
    #[must_use]
    pub const fn depends_on_tree(self) -> bool {
        match self {
            Self::NewTitle
            | Self::NewSlug
            | Self::NewTeaser
            | Self::NewLink
            | Self::StoredTitle
            | Self::StoredSlug
            | Self::StoredTeaser
            | Self::StoredLink => false,
        }
    }

    /// Whether the input comes from the stored state.
    #[must_use]
    pub const fn is_stored(self) -> bool {
        matches!(
            self,
            Self::StoredTitle | Self::StoredSlug | Self::StoredTeaser | Self::StoredLink
        )
    }
}

/// The inputs an extension declares. Default: none; the extension then sees nothing except
/// its return channel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inputs(BTreeSet<InputField>);

impl Inputs {
    /// No inputs.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Adds an input.
    #[must_use]
    pub fn with(mut self, input: InputField) -> Self {
        self.0.insert(input);
        self
    }

    /// Whether `input` is declared.
    #[must_use]
    pub fn contains(&self, input: InputField) -> bool {
        self.0.contains(&input)
    }

    /// Whether nothing is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether any declared input depends on the page tree.
    #[must_use]
    pub fn depends_on_tree(&self) -> bool {
        self.0.iter().any(|input| input.depends_on_tree())
    }

    /// Whether any stored field is declared.
    #[must_use]
    pub fn needs_stored(&self) -> bool {
        self.0.iter().any(|input| input.is_stored())
    }

    /// The signed form: `inputs=` and the names in the order of [`InputField::ALL`] (not
    /// alphabetical), comma-separated, and a newline; always present, also when empty
    /// (ADR 0014, Nr. 4).
    pub(crate) fn canonical(&self) -> String {
        let names: Vec<&str> = self.0.iter().map(|input| input.as_str()).collect();
        format!("inputs={}\n", names.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_unknown_names_are_refused() {
        for input in InputField::ALL {
            assert_eq!(InputField::parse(input.as_str()), Some(input));
        }
        for unknown in [
            "",
            "title",
            "new.layout",
            "stored.",
            "NEW.TITLE",
            "new.title ",
            "other.title",
        ] {
            assert_eq!(InputField::parse(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn no_input_depends_on_the_tree_yet() {
        // turns red when a tree-dependent input is added: step 3 must then compare the tree
        // version before the loader may accept it (ADR 0014, Nr. 1)
        assert!(InputField::ALL.iter().all(|input| !input.depends_on_tree()));
        let all = InputField::ALL
            .into_iter()
            .fold(Inputs::none(), Inputs::with);
        assert!(!all.depends_on_tree());
        assert_eq!(
            all.canonical(),
            "inputs=new.title,new.slug,new.teaser,new.link,\
             stored.title,stored.slug,stored.teaser,stored.link\n"
        );
    }

    #[test]
    fn nothing_is_declared_by_default() {
        let none = Inputs::none();
        assert!(none.is_empty());
        assert!(!none.needs_stored());
        assert!(InputField::ALL.iter().all(|&input| !none.contains(input)));
        assert_eq!(none.canonical(), "inputs=\n");
    }

    #[test]
    fn canonical_form_is_sorted_and_independent_of_order() {
        let a = Inputs::none()
            .with(InputField::StoredTitle)
            .with(InputField::NewSlug)
            .with(InputField::NewTitle);
        let b = Inputs::none()
            .with(InputField::NewTitle)
            .with(InputField::StoredTitle)
            .with(InputField::NewSlug)
            .with(InputField::NewSlug);
        assert_eq!(a, b);
        assert_eq!(a.canonical(), "inputs=new.title,new.slug,stored.title\n");
        assert!(a.needs_stored());
        assert!(!Inputs::none().with(InputField::NewLink).needs_stored());
    }
}
