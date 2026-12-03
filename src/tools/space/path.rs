use std::io::ErrorKind;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;

use super::{classify, redact_display, redact_profile, size_text, Kind, Output};
use crate::tools::space_map::{self, Map, Progress};

fn checked_root(path: &str, show: &impl Fn(&Path) -> String) -> Result<PathBuf, String> {
    let root = std::path::absolute(path).map_err(|_| "--path needs a folder path".to_owned())?;
    if !matches!(
        root.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    ) {
        return Err("--path needs a folder on a drive-letter path".into());
    }
    // A junction or placeholder in the starting path is unreachable from the GUI's map.
    let ancestors: Vec<_> = root.ancestors().filter(|part| part.has_root()).collect();
    for part in ancestors.into_iter().rev() {
        let metadata = std::fs::symlink_metadata(part).map_err(|error| {
            if error.kind() == ErrorKind::NotFound {
                format!("Folder does not exist at {}", show(&root))
            } else {
                format!("Could not read folder {} ({error})", show(part))
            }
        })?;
        match classify(metadata.file_attributes()) {
            Kind::Dir => {}
            Kind::File => return Err(format!("{} is a file. --path needs a folder", show(part))),
            Kind::Cloud | Kind::Reparse => {
                return Err(format!(
                    "Cannot scan through a link or cloud placeholder at {}",
                    show(part)
                ));
            }
        }
    }
    Ok(root)
}

#[derive(Serialize)]
struct Entry {
    name: String,
    path: String,
    level: usize,
    kind: &'static str,
    bytes: u64,
    complete: bool,
}

fn largest(map: &Map, top: usize, depth: usize, show: impl Fn(&Path) -> String) -> Vec<Entry> {
    let children = |parent, level| {
        map.view(parent, top)
            .lines
            .into_iter()
            .map(move |line| (parent, level, line))
    };
    let mut pending: Vec<_> = children(0, 1).collect();
    let mut entries = Vec::new();
    while !pending.is_empty() && entries.len() < top {
        // A child cannot be larger than its parent. A stable sort keeps the view's sibling order.
        pending.sort_by(|a, b| b.2.bytes.cmp(&a.2.bytes).then(a.1.cmp(&b.1)));
        let (parent, level, line) = pending.remove(0);
        if let Some(folder) = line.folder.filter(|_| level < depth) {
            pending.extend(children(folder, level + 1));
        }
        let path = show(&map.path(parent).join(line.name));
        entries.push(Entry {
            name: path.rsplit('\\').next().unwrap_or(&path).to_owned(),
            path,
            level,
            kind: if line.folder.is_some() {
                "folder"
            } else {
                "file"
            },
            bytes: line.bytes,
            complete: !line.partial,
        });
    }
    entries
}

pub(super) fn run(path: &str, top: usize, depth: usize, seconds: u64) -> Result<Output, String> {
    let names = crate::events::local_names();
    let show = |path: &Path| {
        redact_display(
            &redact_profile(path.to_string_lossy().trim_end_matches('\\')),
            &names,
        )
    };
    let root = checked_root(path, &show)?;
    let shown = show(&root);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let map = space_map::scan_until(
        &root,
        space_map::THREADS,
        || Instant::now() >= deadline,
        &Progress::default(),
    );
    let folder = &map.folders[0];
    if folder.unreadable {
        return Err(format!("Could not list folder {shown}"));
    }
    let entries = largest(&map, top, depth, show);
    let mut lines = vec![format!(
        "{} counted in {shown}",
        size_text(folder.total, !map.cancelled)
    )];
    lines.extend(entries.iter().map(|entry| {
        format!(
            "  {}  {} ({})",
            size_text(entry.bytes, entry.complete),
            entry.path,
            entry.kind
        )
    }));
    if map.cancelled {
        lines.push(format!("Time limit reached after {seconds} seconds."));
    }
    if map.unreadable > 0 || map.skipped_links > 0 {
        lines.push(format!(
            "{} unreadable folders and {} links skipped.",
            map.unreadable, map.skipped_links
        ));
    }
    Ok(Output {
        text: lines.join("\n"),
        data: json!({
            "tool": "space",
            "path": shown,
            "counted_bytes": folder.total,
            "walk_seconds": map.elapsed.as_secs_f64(),
            "limits": {
                "seconds": seconds,
                "top": top,
                "depth": depth,
                "time_limit_ended_walk": map.cancelled,
            },
            "largest_entries": entries,
            "unreadable_folders": map.unreadable,
            "reparse_points_not_followed": map.skipped_links,
        }),
    })
}
