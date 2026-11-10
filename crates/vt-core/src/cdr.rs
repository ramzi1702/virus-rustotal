//! Content Disarm and Reconstruction (CDR) proof of concept.
//!
//! CDR does not try to decide whether a file is malicious. It removes the parts of a
//! document that can execute code or carry a payload, then writes back a clean copy.
//! What is left is the content the user actually wants: text, images and layout.
//!
//! This proof of concept handles PDF documents, which are the most common office format
//! able to run scripts on open.

use std::path::Path;

use lopdf::{Dictionary, Document, Object};
use serde::{Deserialize, Serialize};

use crate::error::Error;

/// PDF dictionary keys that can execute code or hide a payload, with the reason we drop them.
const DANGEROUS_KEYS: &[(&str, &str)] = &[
    ("JS", "JavaScript code"),
    ("JavaScript", "JavaScript entry"),
    ("OpenAction", "action run when the document opens"),
    ("AA", "additional actions (page open, close, ...)"),
    ("Launch", "launch of an external program"),
    ("EmbeddedFile", "embedded file"),
    ("EmbeddedFiles", "embedded files entry"),
    ("RichMedia", "rich media object (Flash, video)"),
    ("Movie", "movie object"),
    ("Sound", "sound object"),
];

/// Result of sanitizing a document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrReport {
    /// One line per removed element, saying where it was and what it was.
    pub removed: Vec<String>,
    /// `true` when at least one dangerous element was removed.
    pub was_modified: bool,
}

/// Removes every dangerous key from a dictionary, then does the same inside its values.
///
/// Recursion is needed because a dangerous key is often nested: JavaScript usually hides
/// under `/Names`, and an action under an annotation.
fn clean_dictionary(dict: &mut Dictionary, location: &str, removed: &mut Vec<String>) {
    for (key, reason) in DANGEROUS_KEYS {
        if dict.remove(key.as_bytes()).is_some() {
            removed.push(format!("{location}: removed /{key} ({reason})"));
        }
    }
    for (_, value) in dict.iter_mut() {
        clean_object(value, location, removed);
    }
}

/// Cleans any object: a dictionary, the dictionary of a stream, or every item of an array.
///
/// References are deliberately not followed. They point to top-level objects, which the
/// main loop already visits, so ignoring them also avoids looping forever on a document
/// whose objects reference each other.
fn clean_object(object: &mut Object, location: &str, removed: &mut Vec<String>) {
    match object {
        Object::Dictionary(dict) => clean_dictionary(dict, location, removed),
        Object::Stream(stream) => clean_dictionary(&mut stream.dict, location, removed),
        Object::Array(items) => {
            for item in items.iter_mut() {
                clean_object(item, location, removed);
            }
        }
        _ => {}
    }
}

/// Reads the PDF at `input`, removes its active content, and writes the clean copy to `output`.
///
/// The document structure (pages, text, images) is kept as is. Only the dictionary keys
/// listed in `DANGEROUS_KEYS` are dropped, wherever they appear in the file.
pub fn sanitize_pdf<P: AsRef<Path>, Q: AsRef<Path>>(
    input: P,
    output: Q,
) -> Result<CdrReport, Error> {
    let mut doc =
        Document::load(input.as_ref()).map_err(|e| Error::Cdr(format!("cannot read PDF: {e}")))?;

    let mut removed = Vec::new();

    // Walk every object of the file. Dangerous keys can sit in a plain dictionary
    // (the catalog, a page, an annotation) or in the dictionary attached to a stream.
    for (id, object) in doc.objects.iter_mut() {
        let location = format!("object {} {}", id.0, id.1);
        clean_object(object, &location, &mut removed);
    }

    // The trailer is stored apart from the objects, so it needs the same pass.
    clean_dictionary(&mut doc.trailer, "trailer", &mut removed);

    doc.save(output.as_ref())
        .map_err(|e| Error::Cdr(format!("cannot write clean PDF: {e}")))?;

    Ok(CdrReport {
        was_modified: !removed.is_empty(),
        removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{Object, StringFormat};
    use std::path::PathBuf;

    /// Path of a file inside the repository-level `tests/sample-files` directory.
    fn sample(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/sample-files")
            .join(name)
    }

    /// Builds a small PDF carrying JavaScript that runs when the document opens,
    /// plus an embedded file, and writes it to `path`.
    fn write_malicious_pdf(path: &Path) {
        let mut doc = Document::with_version("1.5");

        let pages_id = doc.new_object_id();

        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set("Parent", Object::Reference(pages_id));
        let page_id = doc.add_object(page);

        let mut pages = Dictionary::new();
        pages.set("Type", Object::Name(b"Pages".to_vec()));
        pages.set("Kids", Object::Array(vec![Object::Reference(page_id)]));
        pages.set("Count", Object::Integer(1));
        doc.objects.insert(pages_id, Object::Dictionary(pages));

        // The action executed on open: show an alert box through JavaScript.
        let mut open_action = Dictionary::new();
        open_action.set("Type", Object::Name(b"Action".to_vec()));
        open_action.set("S", Object::Name(b"JavaScript".to_vec()));
        open_action.set(
            "JS",
            Object::String(b"app.alert('pwned');".to_vec(), StringFormat::Literal),
        );

        // A name tree holding an attachment.
        let mut names = Dictionary::new();
        names.set("EmbeddedFiles", Object::Array(vec![]));

        let mut catalog = Dictionary::new();
        catalog.set("Type", Object::Name(b"Catalog".to_vec()));
        catalog.set("Pages", Object::Reference(pages_id));
        catalog.set("OpenAction", Object::Dictionary(open_action));
        catalog.set("Names", Object::Dictionary(names));
        let catalog_id = doc.add_object(catalog);

        doc.trailer.set("Root", Object::Reference(catalog_id));
        doc.save(path).unwrap();
    }

    #[test]
    fn test_sanitize_removes_javascript_and_attachments() {
        let dir = tempfile::tempdir().unwrap();
        let dirty = dir.path().join("dirty.pdf");
        let clean = dir.path().join("clean.pdf");
        write_malicious_pdf(&dirty);

        let report = sanitize_pdf(&dirty, &clean).unwrap();

        assert!(report.was_modified);
        assert!(report.removed.iter().any(|r| r.contains("/OpenAction")));
        assert!(report.removed.iter().any(|r| r.contains("/EmbeddedFiles")));
    }

    #[test]
    fn test_clean_output_no_longer_contains_javascript() {
        let dir = tempfile::tempdir().unwrap();
        let dirty = dir.path().join("dirty.pdf");
        let clean = dir.path().join("clean.pdf");
        write_malicious_pdf(&dirty);

        // The payload is present before sanitization.
        let before = std::fs::read(&dirty).unwrap();
        assert!(before.windows(9).any(|w| w == b"app.alert"));

        sanitize_pdf(&dirty, &clean).unwrap();

        // ... and gone afterwards.
        let after = std::fs::read(&clean).unwrap();
        assert!(!after.windows(9).any(|w| w == b"app.alert"));
    }

    #[test]
    fn test_clean_output_is_still_a_valid_pdf() {
        let dir = tempfile::tempdir().unwrap();
        let dirty = dir.path().join("dirty.pdf");
        let clean = dir.path().join("clean.pdf");
        write_malicious_pdf(&dirty);

        sanitize_pdf(&dirty, &clean).unwrap();

        // Reconstruction check: the result must still open and keep its page.
        let doc = Document::load(&clean).unwrap();
        assert_eq!(doc.get_pages().len(), 1);
        assert!(doc.catalog().unwrap().get(b"OpenAction").is_err());
    }

    #[test]
    fn test_sanitize_reaches_deeply_nested_javascript() {
        // An annotation inside an array inside a page: the walk must still find it.
        let mut action = Dictionary::new();
        action.set("S", Object::Name(b"JavaScript".to_vec()));
        action.set(
            "JS",
            Object::String(b"app.alert('deep');".to_vec(), StringFormat::Literal),
        );

        let mut annotation = Dictionary::new();
        annotation.set("Type", Object::Name(b"Annot".to_vec()));
        annotation.set("A", Object::Dictionary(action));

        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set(
            "Annots",
            Object::Array(vec![Object::Dictionary(annotation)]),
        );

        let mut removed = Vec::new();
        clean_dictionary(&mut page, "object 1 0", &mut removed);

        assert_eq!(removed.len(), 1);
        assert!(removed[0].contains("/JS"));
    }

    #[test]
    fn test_sanitize_clean_pdf_reports_no_change() {
        let dir = tempfile::tempdir().unwrap();
        let clean = dir.path().join("clean.pdf");

        let report =
            sanitize_pdf(sample("sample.pdf"), &clean).unwrap();

        assert!(!report.was_modified);
        assert!(report.removed.is_empty());

        // The document still has its page after being rewritten.
        let doc = Document::load(&clean).unwrap();
        assert_eq!(doc.get_pages().len(), 1);
    }

    #[test]
    fn test_sanitize_non_pdf_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out.pdf");

        let err = match sanitize_pdf(sample("sample.png"), &output) {
            Ok(_) => panic!("a PNG must not be accepted as a PDF"),
            Err(e) => e,
        };
        assert!(matches!(err, Error::Cdr(_)));
    }

    #[test]
    fn test_sanitize_missing_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("out.pdf");

        assert!(sanitize_pdf(sample("does-not-exist.pdf"), &output).is_err());
    }
}
