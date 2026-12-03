//! Import buttons open the platform file picker on their worker thread.
#[cfg(any(
    not(any(windows, target_os = "android", target_os = "ios", target_os = "macos")),
    test
))]
use std::path::PathBuf;
mod picked;
pub use picked::PickedFile;
#[cfg(any(
    not(any(windows, target_os = "android", target_os = "ios", target_os = "macos")),
    test
))]
use std::process::Command;

/// What one import dialog asks for.
pub struct Filter {
    pub title: &'static str,
    pub name: &'static str,
    pub extensions: &'static [&'static str],
    /// Appended to errors when no picker opens.
    pub unavailable_hint: &'static str,
    /// The largest file the importer reads, or `None` without a size limit. Android copies picked
    /// documents into app storage and refuses one that grows past this instead of filling storage.
    pub max_bytes: Option<u64>,
}

/// Returns one selected filename, cancellation, or a visible picker error.
pub fn pick(filter: &Filter) -> Result<Option<PickedFile>, String> {
    choose(filter, false).map(|paths| paths.into_iter().next())
}

/// Returns all selected files, an empty list on cancellation, or a visible picker error.
pub fn pick_files(filter: &Filter) -> Result<Vec<PickedFile>, String> {
    choose(filter, true)
}

/// Shares filters and fallback tools while preserving each caller's selection mode.
#[cfg_attr(
    any(windows, target_os = "android", target_os = "ios", target_os = "macos"),
    allow(clippy::needless_return)
)]
fn choose(filter: &Filter, multiple: bool) -> Result<Vec<PickedFile>, String> {
    #[cfg(windows)]
    {
        let result = if multiple {
            super::windows::pick_files(filter.title, &windows_filter(filter))
        } else {
            super::windows::pick_file(filter.title, &windows_filter(filter))
                .map(|path| path.into_iter().collect())
        };
        result
            .map(|paths| paths.into_iter().map(PickedFile::from).collect())
            .map_err(|code| {
                format!(
                    "File picker failed (error {code:#x}). {}",
                    filter.unavailable_hint
                )
            })
    }
    #[cfg(target_os = "linux")]
    {
        let result = if multiple {
            super::dbus::pick_files(filter.title, filter.name, &patterns(filter))
        } else {
            super::dbus::pick_file(filter.title, filter.name, &patterns(filter))
                .map(|path| path.into_iter().collect())
        };
        match result {
            Ok(paths) => return Ok(paths.into_iter().map(PickedFile::from).collect()),
            Err(error) => {
                tracing::debug!("portal file chooser unavailable ({error}); trying dialog tools")
            }
        }
    }
    #[cfg(target_os = "android")]
    return super::android::pick_documents(multiple, filter.max_bytes)
        .map_err(|error| format!("{error}."))?
        .ok_or_else(|| unavailable("no document picker is available", filter))
        .and_then(|paths| selected(filter, paths.into_iter().map(PickedFile::copied).collect()));
    #[cfg(target_os = "ios")]
    return super::ios::pick_documents(multiple, filter.max_bytes)
        .and_then(|paths| selected(filter, paths.into_iter().map(PickedFile::copied).collect()));
    #[cfg(target_os = "macos")]
    return selected(filter, super::macos::pick_files(filter.title, multiple))
        .map(|paths| paths.into_iter().map(PickedFile::from).collect());
    #[cfg(not(any(windows, target_os = "android", target_os = "ios", target_os = "macos")))]
    selected(filter, run_tools(tool_commands(filter, multiple), filter)?)
        .map(|paths| paths.into_iter().map(PickedFile::from).collect())
}

/// Keeps picked files with an accepted extension; picking only other files is a visible error.
#[cfg(any(not(windows), test))]
fn selected<T: AsRef<std::path::Path>>(filter: &Filter, paths: Vec<T>) -> Result<Vec<T>, String> {
    let picked = !paths.is_empty();
    let accepted: Vec<T> = paths
        .into_iter()
        .filter(|path| {
            path.as_ref()
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    filter
                        .extensions
                        .iter()
                        .any(|accepted| extension.eq_ignore_ascii_case(accepted))
                })
        })
        .collect();
    if picked && accepted.is_empty() {
        let kinds = filter
            .extensions
            .iter()
            .map(|extension| format!(".{extension}"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!("Choose a {kinds} file."));
    }
    Ok(accepted)
}

/// Derives the Windows and Linux filters from the selected import extensions.
#[cfg(any(
    not(any(target_os = "android", target_os = "ios", target_os = "macos")),
    test
))]
fn patterns(filter: &Filter) -> Vec<String> {
    filter
        .extensions
        .iter()
        .map(|extension| format!("*.{extension}"))
        .collect()
}

/// The Open dialog's filter: `name\0pattern;pattern\0\0`.
#[cfg(any(windows, test))]
fn windows_filter(filter: &Filter) -> String {
    format!("{}\0{}\0\0", filter.name, patterns(filter).join(";"))
}

/// Runs the first picker tool that launches; a launched tool's failure counts as cancellation.
#[cfg(not(any(windows, target_os = "android", target_os = "ios", target_os = "macos")))]
fn run_tools(commands: Vec<Command>, filter: &Filter) -> Result<Vec<PathBuf>, String> {
    let mut launch_error = None;
    for mut command in commands {
        match command.output() {
            Ok(output) if output.status.success() => {
                return Ok(output_paths(&output.stdout));
            }
            Ok(_) => return Ok(Vec::new()),
            Err(error) => launch_error = Some(error),
        }
    }
    let reason = launch_error.map_or_else(|| "no picker".to_owned(), |error| error.to_string());
    Err(unavailable(&reason, filter))
}

/// The visible error when no picker could open, followed by the caller's alternative.
#[cfg(not(any(windows, target_os = "macos")))]
fn unavailable(reason: &str, filter: &Filter) -> String {
    let hint = if cfg!(target_os = "android") {
        "Enable a document picker and try importing again."
    } else {
        filter.unavailable_hint
    };
    format!("File picker unavailable: {reason}. {}", hint)
}

/// Reads one selected path per line, preserving spaces and ignoring empty output lines.
#[cfg(any(
    not(any(windows, target_os = "android", target_os = "ios", target_os = "macos")),
    test
))]
fn output_paths(output: &[u8]) -> Vec<PathBuf> {
    String::from_utf8_lossy(output)
        .lines()
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// Picker tools in fallback order; Linux reaches these only when the portal is unavailable.
#[cfg(any(
    not(any(windows, target_os = "android", target_os = "ios", target_os = "macos")),
    test
))]
fn tool_commands(filter: &Filter, multiple: bool) -> Vec<Command> {
    let (title, name) = (filter.title, filter.name);
    let patterns = patterns(filter).join(" ");
    let mut zenity = Command::new("zenity");
    zenity.args([
        "--file-selection".to_owned(),
        format!("--title={title}"),
        format!("--file-filter={name} | {patterns}"),
    ]);
    let mut kdialog = Command::new("kdialog");
    kdialog.args([
        "--title".to_owned(),
        title.to_owned(),
        "--getopenfilename".to_owned(),
        ".".to_owned(),
        format!("{patterns}|{name}"),
    ]);
    if multiple {
        zenity.args(["--multiple", "--separator=\n"]);
        kdialog.args(["--multiple", "--separate-output"]);
    }
    vec![zenity, kdialog]
}
