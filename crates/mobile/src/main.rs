use std::path::{Path, PathBuf};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        usage();
    };
    let paths = args.map(PathBuf::from).collect::<Vec<_>>();
    if command == "patch" {
        if paths.len() < 2 {
            usage();
        }
        let is_ipa = paths[0].extension().and_then(|ext| ext.to_str()) == Some("ipa");
        if is_ipa {
            if paths.len() != 2 {
                usage();
            }
            return match phoenix_mobile::write_patched_ipa(&paths[0], &paths[1]) {
                Ok(report) => println!("{report:#?}"),
                Err(error) => {
                    eprintln!("patch failed: {error}");
                    std::process::exit(1);
                }
            };
        }
        let mut extra_data = Vec::new();
        for spec in &paths[2..] {
            let Some(spec) = spec.to_str().and_then(|spec| spec.split_once('=')) else {
                usage();
            };
            let data = match std::fs::read(spec.1) {
                Ok(data) => data,
                Err(error) => {
                    eprintln!("failed to read extra APK entry {}: {error}", spec.1);
                    std::process::exit(1);
                }
            };
            extra_data.push((spec.0.to_string(), data));
        }
        let extra_entries = extra_data
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect::<Vec<_>>();
        return match phoenix_mobile::write_patched_apk_with_entries(
            &paths[0],
            &paths[1],
            &extra_entries,
        ) {
            Ok(report) => println!("{report:#?}"),
            Err(error) => {
                eprintln!("patch failed: {error}");
                std::process::exit(1);
            }
        };
    }
    if command != "inspect" || paths.is_empty() {
        usage();
    }
    let first_extension = paths[0].extension().and_then(|ext| ext.to_str());
    let result = match first_extension {
        Some("apk") if paths.len() == 1 => phoenix_mobile::inspect_apk(&paths[0])
            .map(|report| format!("{report:#?}"))
            .map_err(|error| error.to_string()),
        Some("apk") if paths.iter().all(|path| is_apk(path)) => {
            phoenix_mobile::inspect_split_set(&paths)
                .map(|report| format!("{report:#?}"))
                .map_err(|error| error.to_string())
        }
        Some("ipa") if paths.len() == 1 => phoenix_mobile::inspect_ipa_executable(&paths[0])
            .map(|(inventory, macho)| format!("inventory:\n{inventory:#?}\nmacho:\n{macho:#?}"))
            .map_err(|error| error.to_string()),
        _ => {
            eprintln!("expected one .ipa, one .apk, or multiple .apk split files");
            std::process::exit(2);
        }
    };
    match result {
        Ok(report) => println!("{report}"),
        Err(error) => {
            eprintln!("inspection failed: {error}");
            std::process::exit(1);
        }
    }
}

fn is_apk(path: &Path) -> bool {
    path.extension().and_then(|ext| ext.to_str()) == Some("apk")
}

fn usage() -> ! {
    eprintln!("usage: phoenix-mobile inspect <package.apk|package.ipa> [split.apk ...]");
    eprintln!("       phoenix-mobile patch <input.apk|input.ipa> <output.apk|output.ipa> [zip-entry=host-file ...]");
    std::process::exit(2)
}
