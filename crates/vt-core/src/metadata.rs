//! Executable, document, and media metadata extraction.
//!
//! This module analyzes file layouts to extract headers, sections, dependencies,
//! import/export symbols (for PE/ELF/Mach-O binaries), structural metadata (for PDFs),
//! listing and compression information (for ZIP archives), and dimensional metadata (for images).

use chrono::DateTime;
use std::fs::File;
use std::path::Path;

use crate::error::Error;
use crate::models::{
    BinaryMetadata, BinarySection, FileMetadata, FormatMetadata, ImageMetadata, PdfMetadata,
    ZipMemberInfo, ZipMetadata,
};

/// Calculates the Shannon entropy of a slice of bytes.
///
/// Returns a value between 0.0 (totally uniform/predictable) and 8.0 (completely random).
pub fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut frequencies = [0u32; 256];
    for &byte in data {
        frequencies[byte as usize] += 1;
    }
    let mut entropy = 0.0;
    let len = data.len() as f64;
    for &freq in &frequencies {
        if freq > 0 {
            let probability = freq as f64 / len;
            entropy -= probability * probability.log2();
        }
    }
    entropy
}

/// Helper to map machine code values to human-readable strings.
fn get_machine_string(machine: u16) -> String {
    match machine {
        0x014c => "Intel 386".to_string(),
        0x8664 => "AMD64 (x64)".to_string(),
        0xaa64 => "ARM64".to_string(),
        0x01c4 => "ARM Thumb".to_string(),
        0x0200 => "Intel Itanium (IA-64)".to_string(),
        _ => format!("Unknown (0x{:04x})", machine),
    }
}

/// Helper to map ELF machine values to human-readable CPU architectures.
fn get_elf_machine_string(machine: u16) -> String {
    match machine {
        3 => "Intel 80386".to_string(),
        40 => "ARM".to_string(),
        62 => "Advanced Micro Devices X86-64".to_string(),
        183 => "AArch64 (64-bit ARM)".to_string(),
        _ => format!("Unknown (0x{:x})", machine),
    }
}

/// Main entry point to extract static analysis metadata from a file.
pub fn extract_file_metadata<P: AsRef<Path>>(path: P) -> Result<FileMetadata, Error> {
    let path_ref = path.as_ref();

    // 1. Detect MIME Type
    let mime_type = match infer::get_from_path(path_ref) {
        Ok(Some(info)) => info.mime_type().to_string(),
        _ => mime_guess::from_path(path_ref)
            .first_or_octet_stream()
            .to_string(),
    };

    // Read full file bytes for parsers that require memory buffers (Goblin PE/ELF)
    let bytes = std::fs::read(path_ref)?;

    // 2. Parse Binary Executables (PE, ELF, Mach-O)
    if let Ok(obj) = goblin::Object::parse(&bytes) {
        match obj {
            goblin::Object::PE(pe) => {
                let compile_time = pe.header.coff_header.time_date_stamp;
                let compile_date = DateTime::from_timestamp(compile_time as i64, 0);

                let imports = pe
                    .imports
                    .iter()
                    .map(|imp| imp.name.to_string())
                    .collect::<Vec<String>>();

                let exports = pe
                    .exports
                    .iter()
                    .map(|exp| exp.name.unwrap_or_default().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<String>>();

                let mut sections = Vec::new();
                for sec in &pe.sections {
                    let name = String::from_utf8_lossy(&sec.name)
                        .trim_end_matches('\0')
                        .to_string();
                    let virtual_size = sec.virtual_size as u64;
                    let raw_size = sec.size_of_raw_data as u64;
                    let start = sec.pointer_to_raw_data as usize;
                    let end = start + sec.size_of_raw_data as usize;
                    let entropy = if end <= bytes.len() {
                        calculate_entropy(&bytes[start..end])
                    } else {
                        0.0
                    };

                    sections.push(BinarySection {
                        name,
                        virtual_size,
                        raw_size,
                        entropy,
                    });
                }

                let meta = BinaryMetadata {
                    format: "PE".to_string(),
                    entry_point: Some(pe.entry as u64),
                    machine: Some(get_machine_string(pe.header.coff_header.machine)),
                    compile_time: compile_date,
                    imports,
                    exports,
                    sections,
                };
                return Ok(FileMetadata {
                    mime_type,
                    format: FormatMetadata::Executable(meta),
                });
            }
            goblin::Object::Elf(elf) => {
                let imports = elf
                    .libraries
                    .iter()
                    .map(|lib| lib.to_string())
                    .collect::<Vec<String>>();

                // Gather dynamic symbol names as exports
                let mut exports = Vec::new();
                for sym in elf.dynsyms.iter() {
                    if sym.is_import() {
                        continue;
                    }
                    if let Some(name) = elf.dynstrtab.get_at(sym.st_name)
                        && !name.is_empty()
                    {
                        exports.push(name.to_string());
                    }
                }

                let mut sections = Vec::new();
                for sec in elf.section_headers.iter() {
                    if let Some(name) = elf.shdr_strtab.get_at(sec.sh_name) {
                        let name_str = name.to_string();
                        let virtual_size = sec.sh_size;
                        let raw_size = sec.sh_size;
                        let start = sec.sh_offset as usize;
                        let end = start + sec.sh_size as usize;
                        let entropy = if end <= bytes.len() {
                            calculate_entropy(&bytes[start..end])
                        } else {
                            0.0
                        };

                        sections.push(BinarySection {
                            name: name_str,
                            virtual_size,
                            raw_size,
                            entropy,
                        });
                    }
                }

                let meta = BinaryMetadata {
                    format: "ELF".to_string(),
                    entry_point: Some(elf.entry),
                    machine: Some(get_elf_machine_string(elf.header.e_machine)),
                    compile_time: None,
                    imports,
                    exports,
                    sections,
                };
                return Ok(FileMetadata {
                    mime_type,
                    format: FormatMetadata::Executable(meta),
                });
            }
            #[allow(clippy::collapsible_match)]
            goblin::Object::Mach(macho) => {
                if let goblin::mach::Mach::Binary(bin) = macho {
                    let machine_str = format!("Mach-O CPU Type: {}", bin.header.cputype);

                    let imports = bin
                        .imports()
                        .map(|imps| imps.iter().map(|imp| imp.name.to_string()).collect())
                        .unwrap_or_default();

                    let exports = bin
                        .exports()
                        .map(|exps| exps.iter().map(|exp| exp.name.to_string()).collect())
                        .unwrap_or_default();

                    let mut sections = Vec::new();
                    for seg in &bin.segments {
                        let name = seg.name().unwrap_or_default().to_string();
                        let virtual_size = seg.vmsize;
                        let raw_size = seg.filesize;
                        let start = seg.fileoff as usize;
                        let end = start + seg.filesize as usize;
                        let entropy = if end <= bytes.len() {
                            calculate_entropy(&bytes[start..end])
                        } else {
                            0.0
                        };

                        sections.push(BinarySection {
                            name,
                            virtual_size,
                            raw_size,
                            entropy,
                        });
                    }

                    let meta = BinaryMetadata {
                        format: "Mach-O".to_string(),
                        entry_point: Some(bin.entry),
                        machine: Some(machine_str),
                        compile_time: None,
                        imports,
                        exports,
                        sections,
                    };
                    return Ok(FileMetadata {
                        mime_type,
                        format: FormatMetadata::Executable(meta),
                    });
                }
            }
            _ => {}
        }
    }

    // 3. Parse PDF Document
    if (mime_type == "application/pdf" || path_ref.extension().is_some_and(|ext| ext == "pdf"))
        && let Ok(doc) = lopdf::Document::load(path_ref)
    {
        let page_count = Some(doc.get_pages().len());
        let is_encrypted = doc.is_encrypted();

        let mut title = None;
        let mut author = None;

        if let Ok(info_obj) = doc.trailer.get(b"Info")
            && let Ok(info_id) = info_obj.as_reference()
            && let Ok(info_dict) = doc.get_object(info_id).and_then(|o| o.as_dict())
        {
            if let Ok(t_obj) = info_dict.get(b"Title") {
                title = t_obj
                    .as_reference()
                    .ok()
                    .and_then(|id| doc.get_object(id).ok())
                    .or(Some(t_obj))
                    .and_then(|o| o.as_str().ok())
                    .map(|s| String::from_utf8_lossy(s).to_string());
            }
            if let Ok(a_obj) = info_dict.get(b"Author") {
                author = a_obj
                    .as_reference()
                    .ok()
                    .and_then(|id| doc.get_object(id).ok())
                    .or(Some(a_obj))
                    .and_then(|o| o.as_str().ok())
                    .map(|s| String::from_utf8_lossy(s).to_string());
            }
        }
        return Ok(FileMetadata {
            mime_type,
            format: FormatMetadata::Pdf(PdfMetadata {
                version: doc.version.clone(),
                page_count,
                title,
                author,
                is_encrypted,
            }),
        });
    }

    // 4. Parse ZIP Archive
    if (mime_type == "application/zip" || path_ref.extension().is_some_and(|ext| ext == "zip"))
        && let Ok(file) = File::open(path_ref)
        && let Ok(mut archive) = zip::ZipArchive::new(file)
    {
        let file_count = archive.len();
        let mut total_uncompressed_size = 0;
        let mut files = Vec::new();

        for i in 0..archive.len() {
            if let Ok(f) = archive.by_index(i) {
                total_uncompressed_size += f.size();
                files.push(ZipMemberInfo {
                    // Hostile archives may carry undecodable names: keep the entry, decode lossily.
                    path: f.name().map_or_else(
                        |_| String::from_utf8_lossy(f.name_raw()).into_owned(),
                        std::borrow::Cow::into_owned,
                    ),
                    size: f.size(),
                    is_directory: f.is_dir(),
                });
            }
        }

        return Ok(FileMetadata {
            mime_type,
            format: FormatMetadata::Zip(ZipMetadata {
                file_count,
                total_uncompressed_size,
                files,
            }),
        });
    }

    // 5. Parse Image File
    if mime_type.starts_with("image/")
        && let Ok(img_reader) = image::ImageReader::open(path_ref)
        && let Ok(img_reader) = img_reader.with_guessed_format()
        // Only read the header: decoding pixels of an untrusted upload would let a
        // tiny "decompression bomb" image allocate gigabytes.
        && let Ok(decoder) = img_reader.into_decoder()
    {
        use image::ImageDecoder;
        let (width, height) = decoder.dimensions();
        let color_type = format!("{:?}", decoder.color_type());

        return Ok(FileMetadata {
            mime_type,
            format: FormatMetadata::Image(ImageMetadata {
                width,
                height,
                color_type,
            }),
        });
    }

    // 6. Generic File Metadata fallback
    Ok(FileMetadata {
        mime_type,
        format: FormatMetadata::Generic,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_calculate_entropy_constant() {
        let zeros = vec![0u8; 100];
        assert_eq!(calculate_entropy(&zeros), 0.0);
    }

    #[test]
    fn test_calculate_entropy_max() {
        let mut bytes = Vec::new();
        for val in 0..=255 {
            bytes.push(val as u8);
        }
        assert!((calculate_entropy(&bytes) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn test_calculate_entropy_empty() {
        assert_eq!(calculate_entropy(&[]), 0.0);
    }

    #[test]
    fn test_calculate_entropy_two_symbols() {
        // Half zeros, half ones: exactly one bit of entropy.
        let mut bytes = vec![0u8; 50];
        bytes.extend(vec![1u8; 50]);
        assert!((calculate_entropy(&bytes) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn test_pe_machine_strings() {
        assert_eq!(get_machine_string(0x014c), "Intel 386");
        assert_eq!(get_machine_string(0x8664), "AMD64 (x64)");
        assert_eq!(get_machine_string(0xaa64), "ARM64");
        assert_eq!(get_machine_string(0x1234), "Unknown (0x1234)");
    }

    #[test]
    fn test_elf_machine_strings() {
        assert_eq!(get_elf_machine_string(3), "Intel 80386");
        assert_eq!(get_elf_machine_string(62), "Advanced Micro Devices X86-64");
        assert_eq!(get_elf_machine_string(183), "AArch64 (64-bit ARM)");
        assert_eq!(get_elf_machine_string(0xff), "Unknown (0xff)");
    }

    #[test]
    fn test_extract_metadata_uses_extension_when_content_unknown() {
        // Bytes with no magic number: MIME must fall back to the extension.
        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("notes.json");
        std::fs::write(&file_path, b"{\"a\": 1}").unwrap();

        let metadata = extract_file_metadata(&file_path).unwrap();
        assert_eq!(metadata.mime_type, "application/json");
        assert!(matches!(metadata.format, FormatMetadata::Generic));
    }

    #[test]
    fn test_extract_metadata_corrupt_zip_falls_back_to_generic() {
        // Right extension, wrong content: the ZIP parser fails and we degrade gracefully.
        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("broken.zip");
        std::fs::write(&file_path, b"this is not a zip archive at all").unwrap();

        let metadata = extract_file_metadata(&file_path).unwrap();
        assert!(matches!(metadata.format, FormatMetadata::Generic));
    }

    #[test]
    fn test_extract_metadata_missing_file() {
        assert!(extract_file_metadata("no/such/file.bin").is_err());
    }

    #[test]
    fn test_extract_generic_metadata() {
        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("test.txt");
        let mut file = File::create(&file_path).unwrap();
        file.write_all(b"Hello world static testing").unwrap();

        let metadata = extract_file_metadata(&file_path).unwrap();
        assert_eq!(metadata.mime_type, "text/plain");
        assert!(matches!(metadata.format, FormatMetadata::Generic));
    }
}
