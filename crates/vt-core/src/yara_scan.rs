//! Signature scanning using the YARA-X engine.
//!
//! Provides the matcher engine to check binary streams and local files against YARA-X rules,
//! returning matching rules, metadata tags, and offset hits.

use crate::error::Error;
use crate::models::YaraMatch;
use std::fs;
use std::path::Path;
use yara_x::MetaValue;
use yara_x::{Compiler, Rules, Scanner};

/// Wrapper over YARA-X scanner to manage compiled signature rules.
pub struct YaraScanner {
    rules: Rules,
}

impl YaraScanner {
    /// Compiles YARA rules from a raw string source.
    pub fn from_source<S: AsRef<str>>(source: S) -> Result<Self, Error> {
        let mut compiler = Compiler::new();
        compiler
            .add_source(source.as_ref())
            .map_err(|e| Error::Yara(format!("YARA compile error: {:?}", e)))?;

        let rules = compiler.build();
        Ok(Self { rules })
    }

    /// Recursively loads and compiles all `.yar` or `.yara` rules found in a directory.
    pub fn from_directory<P: AsRef<Path>>(dir_path: P) -> Result<Self, Error> {
        let mut compiler = Compiler::new();
        let path = dir_path.as_ref();

        if !path.exists() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("YARA directory not found: {:?}", path),
            )));
        }

        Self::add_rules_from_dir_recursive(&mut compiler, path)?;

        let rules = compiler.build();
        Ok(Self { rules })
    }

    /// Recursively walks a directory and compiles all YARA source files.
    fn add_rules_from_dir_recursive(compiler: &mut Compiler, path: &Path) -> Result<(), Error> {
        if path.is_dir() {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let sub_path = entry.path();
                if sub_path.is_dir() {
                    Self::add_rules_from_dir_recursive(compiler, &sub_path)?;
                } else if let Some(ext) = sub_path.extension() {
                    if ext == "yar" || ext == "yara" {
                        let content = fs::read_to_string(&sub_path)?;
                        compiler.add_source(content.as_str()).map_err(|e| {
                            Error::Yara(format!("Compile error in {:?}: {:?}", sub_path, e))
                        })?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Scans an in-memory buffer and returns a list of matching rules.
    pub fn scan_buffer(&self, buffer: &[u8]) -> Result<Vec<YaraMatch>, Error> {
        let mut scanner = Scanner::new(&self.rules);
        let scan_results = scanner
            .scan(buffer)
            .map_err(|e| Error::Yara(format!("YARA scan failure: {:?}", e)))?;

        let mut matches = Vec::new();
        for rule in scan_results.matching_rules() {
            let rule_name = rule.identifier().to_string();
            let namespace = if rule.namespace().is_empty() {
                None
            } else {
                Some(rule.namespace().to_string())
            };

            let tags = rule
                .tags()
                .map(|t| t.identifier().to_string())
                .collect::<Vec<String>>();

            // Parse metadata values into JSON object
            let mut metadata_map = serde_json::Map::new();
            for (ident, meta_val) in rule.metadata() {
                let value = match meta_val {
                    MetaValue::Integer(i) => serde_json::Value::Number(i.into()),
                    MetaValue::Float(f) => {
                        if let Some(num) = serde_json::Number::from_f64(f) {
                            serde_json::Value::Number(num)
                        } else {
                            serde_json::Value::Null
                        }
                    }
                    MetaValue::Bool(b) => serde_json::Value::Bool(b),
                    MetaValue::String(s) => serde_json::Value::String(s.to_string()),
                    MetaValue::Bytes(b) => {
                        serde_json::Value::String(String::from_utf8_lossy(b.as_ref()).to_string())
                    }
                };
                metadata_map.insert(ident.to_string(), value);
            }

            matches.push(YaraMatch {
                rule_name,
                namespace,
                tags,
                metadata: serde_json::Value::Object(metadata_map),
            });
        }

        Ok(matches)
    }

    /// Scans a local file on disk and returns its matched rules.
    pub fn scan_file<P: AsRef<Path>>(&self, path: P) -> Result<Vec<YaraMatch>, Error> {
        let bytes = fs::read(path)?;
        self.scan_buffer(&bytes)
    }
}

pub fn load_yara_rules(rules_dir: &str) -> String {
    let mut combined = String::new();
    let entries = std::fs::read_dir(rules_dir)
        .unwrap_or_else(|e| panic!("failed to read YARA rules dir '{rules_dir}': {e}"));

    for entry in entries {
        let entry = entry.expect("failed to read directory entry");
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("yar") {
            let contents = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read '{}': {e}", path.display()));
            combined.push_str(&contents);
            combined.push('\n');
        }
    }

    combined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_yara_scanner_matching() {
        let rule_source = r#"
            rule TestEicarRule {
                meta:
                    description = "Matches standard EICAR test string"
                    severity = "critical"
                    is_test = true
                strings:
                    $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
                condition:
                    $eicar
            }
        "#;

        let scanner = YaraScanner::from_source(rule_source).unwrap();

        // Non-matching buffer
        let clean_buffer = b"This is clean data with no signatures.";
        let clean_matches = scanner.scan_buffer(clean_buffer).unwrap();
        assert!(clean_matches.is_empty());

        // Matching buffer
        let malicious_buffer =
            b"Standard check: EICAR-STANDARD-ANTIVIRUS-TEST-FILE signature matches.";
        let matches = scanner.scan_buffer(malicious_buffer).unwrap();

        assert_eq!(matches.len(), 1);
        let m = &matches[0];
        assert_eq!(m.rule_name, "TestEicarRule");

        // Verify metadata retrieval
        let metadata = &m.metadata;
        assert_eq!(
            metadata["description"],
            "Matches standard EICAR test string"
        );
        assert_eq!(metadata["severity"], "critical");
        assert_eq!(metadata["is_test"], true);
    }
}
